// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 server inbound listener.
//!
//! Layers per-socket obfuscation (`Salamander`/`Gecko`) below [`MultiSocketUdpAdapter`],
//! runs QUIC + HTTP/3 `/auth` (`233`) with unauthenticated `masquerade` fallback (`404`/
//! `string`/`file`/`proxy`), holds `h3::server::Connection` alive across the connection
//! lifetime so raw QUIC `0x401` TCP bi-streams and RFC 9221 UDP datagrams coexist cleanly,
//! and enforces per-connection Brutal/BBR switching, `QuicMemoryBudget`, and live user
//! kick/expiry revocation.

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
use http::{HeaderValue, Method, Response, StatusCode};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::pki_types::CertificateDer;
#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_config_adapter::{
    InboundAccessControl, InboundHandlerPlan, NativeHysteria2InboundPlan, NativeQuicCongestion,
    NativeQuicGeneralPlan, GeneralQuicLimits, mbps_to_bps,
};
use weneed_quic_transport::congestion::{
    BbrProfile, CongestionStrategy, ProfiledBbrConfig, SwitchableCongestionFactory,
    SwitchableCongestionHandle,
};
use weneed_h3_transport::{h3, h3_quinn};
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Network;
use weneed_routing_core::{Host, InboundIdentity, InboundProtocol};

use super::accounts::{Hysteria2AuthOutcome, Hysteria2AuthenticatedUser, Hysteria2InboundRuntime};
use super::masquerade::PreparedMasquerade;
use super::obfs::ObfsUdpSocket;
use super::quic_ech::QuicInitialHelloCache;
use super::protocol::{
    AUTH_PATH, AUTH_RESPONSE_STATUS, CLOSE_ERR_CODE_OK, FRAME_TYPE_TCP_REQUEST, HEADER_AUTH,
    HEADER_CC_RX, HEADER_PADDING, HEADER_UDP, parse_cc_rx_header, parse_host_port,
    random_padding_ascii, read_tcp_request_after_type, read_varint, write_tcp_response,
};
#[cfg(feature = "udp-relay")]
use super::protocol::{
    DEFAULT_MAX_DATAGRAM_FRAME_SIZE, UdpDatagramFrame, UdpDefragmenter, encode_fragmented_udp,
    parse_destination,
};
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeUploadReady};
use weneed_platform_net::ntp_clock::NtpClock;
use crate::hooks::NullMuxObserver;
use weneed_quic_transport::{
    MultiSocketUdpAdapter, QuicMemoryBudget, QuicTransportSpec, QuicWindowDefaults,
    build_transport_windows, prepare_endpoint_config,
};
use weneed_tls_certs::raw_tls_config::{PreparedServerTls, prepared_server_with_admission};
use crate::inbound::InboundServices;
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::stats_hooks::NewConnectionMetadata;
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MASQ_BODY_CAP: usize = 512 * 1024;
const UNATTENDED_MASQ_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_LISTEN_ORIGIN_ENTRIES: usize = 4096;
const H3_UNI_STREAM_CONTROL: u64 = 0x00;
const H3_UNI_STREAM_QPACK_ENCODER: u64 = 0x02;
const H3_UNI_STREAM_QPACK_DECODER: u64 = 0x03;
const MAX_PENDING_UNI_CLASSIFIERS: usize = 8;
const UNI_STREAM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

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
    fn record(
        &self,
        peer: SocketAddr,
        dcid: Option<&[u8]>,
        origin: ListenPacketOrigin,
    ) {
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
    if pkt.len() < 7 {
        return None;
    }
    let (&[first, _, _, _, _, dcid_len_u8], rest) = pkt.split_first_chunk::<6>()?;
    if (first & 0x80) == 0 {
        return None;
    }
    let dcid_len = usize::from(dcid_len_u8);
    if dcid_len > 20 {
        return None;
    }
    rest.get(..dcid_len)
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
    ech_cache: Option<Arc<QuicInitialHelloCache>>,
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
        ech_cache: Option<Arc<QuicInitialHelloCache>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            bound_local_addr,
            acl,
            tracker,
            ech_cache,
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
                        let Some(in_buf) = buffers.get(i) else {
                            break;
                        };
                        let pkt_len = item.len.min(in_buf.len());
                        let pkt_local_ip = item
                            .dst_ip
                            .map(|ip| ip.to_canonical())
                            .or_else(|| {
                                let bound_ip = self.bound_local_addr.ip().to_canonical();
                                (!bound_ip.is_unspecified()).then_some(bound_ip)
                            });
                        let origin_local_addr = SocketAddr::new(
                            pkt_local_ip.unwrap_or_else(|| self.bound_local_addr.ip().to_canonical()),
                            self.bound_local_addr.port(),
                        );
                        let stride = if item.stride > 0 && item.stride < pkt_len {
                            item.stride
                        } else {
                            pkt_len
                        };
                        let dcid = in_buf
                            .get(..stride)
                            .and_then(parse_quic_long_header_dcid);
                        if let Some(ref ech_cache) = self.ech_cache
                            && stride > 0
                            && let Some(full) = in_buf.get(..pkt_len)
                        {
                            for seg in full.chunks(stride) {
                                ech_cache.feed_datagram(canonical_peer, seg);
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
                        if kept != i
                            && let Some((left, right)) = buffers.split_at_mut_checked(i)
                            && let (Some(dst_buf), Some(src_buf), Some(dst_meta)) = (
                                left.get_mut(kept),
                                right.first(),
                                meta.get_mut(kept),
                            )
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
                            *dst_meta = moved;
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

/// Prepared `protocol: "hysteria2"` inbound handler configuration and live user store.
pub struct PreparedHysteria2Inbound {
    pub tag: Box<str>,
    pub identity: Arc<InboundIdentity>,
    pub plan: NativeHysteria2InboundPlan,
    pub runtime: Hysteria2InboundRuntime,
    pub tls: PreparedServerTls,
    pub masquerade: PreparedMasquerade,
    pub general_quic: NativeQuicGeneralPlan,
    pub quic_limits: GeneralQuicLimits,
    listen_tracker: Arc<ListenOriginTracker>,
    ech_cache: Option<Arc<QuicInitialHelloCache>>,
}

impl PreparedHysteria2Inbound {
    /// Prepares immutable configuration, TLS, masquerade responder, and live account store for a Hysteria 2 inbound.
    ///
    /// # Errors
    /// Returns a static error description if the plan, TLS server config, or masquerade responder is invalid.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        ntp_clock: &Arc<NtpClock>,
        general_quic: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
    ) -> Result<Self, &'static str> {
        let Some(plan) = handler.hysteria2().cloned() else {
            return Err("expected validated Hysteria 2 inbound plan");
        };
        let tls = prepared_server_with_admission(plan.tls())
            .map_err(|_| "Hysteria 2 inbound TLS configuration failed")?;
        let masquerade = PreparedMasquerade::from_plan(plan.masquerade())
            .map_err(|_| "Hysteria 2 inbound masquerade initialization failed")?;
        let tag: Box<str> = handler.tag().into();
        let runtime = Hysteria2InboundRuntime::from_plan(&plan).with_clock(Arc::clone(ntp_clock));
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Hysteria2));
        let ech_cache = plan
            .tls()
            .ech()
            .is_some()
            .then(|| Arc::new(QuicInitialHelloCache::default()));
        Ok(Self {
            tag,
            identity,
            plan,
            runtime,
            tls,
            masquerade,
            general_quic,
            quic_limits,
            listen_tracker: Arc::new(ListenOriginTracker::default()),
            ech_cache,
        })
    }
}

/// Return tuple of [`prepare_hysteria2_endpoint`]: bound QUIC endpoint, primary ACL, per-connection cost, and optional Realm demux socket.
pub type PreparedHysteria2Endpoint = (
    quinn::Endpoint,
    Option<Arc<InboundAccessControl>>,
    u64,
    Option<Arc<crate::hysteria_realm::RealmDemuxUdpSocket>>,
);

/// Binds the QUIC/H3 endpoint synchronously on the active tokio runtime BEFORE reporting ready,
/// returning a serving future that runs until the session stop signal is cancelled.
///
/// # Errors
/// Returns an I/O error if no sockets are provided, TLS/obfuscation setup fails, or QUIC endpoint binding fails.
pub fn prepare_hysteria2_endpoint(
    prepared: &PreparedHysteria2Inbound,
    bound_sockets: Vec<crate::inbound::BoundDatagram>,
    services: &InboundServices,
    max_active_sessions: usize,
    max_pending_handshakes: usize,
) -> io::Result<PreparedHysteria2Endpoint> {
    let Some(first_socket) = bound_sockets.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Hysteria 2 inbound requires at least one bound UDP socket",
        ));
    };
    let primary_acl = first_socket.access_control.clone();
    let default_acls: Arc<[Option<Arc<InboundAccessControl>>]> = bound_sockets
        .iter()
        .map(|bs| bs.access_control.clone())
        .collect::<Vec<_>>()
        .into();
    let local_quic_cfg = prepared.plan.quic();
    let (endpoint_cfg, reset_key) = prepare_endpoint_config(local_quic_cfg.disable_stateless_reset)?;

    let mut wrapped_sockets: Vec<Arc<dyn quinn::AsyncUdpSocket>> =
        Vec::with_capacity(bound_sockets.len());
    let has_obfs = !matches!(
        prepared.plan.obfs(),
        weneed_config_adapter::Hysteria2Obfs::None
    );
    let has_realm = prepared.plan.realm().is_some();
    let socket_quic_general = NativeQuicGeneralPlan {
        gso: !has_obfs && !has_realm && prepared.general_quic.gso && local_quic_cfg.gso,
        ecn: prepared.general_quic.ecn,
    };
    let mut realm_demux: Option<Arc<crate::hysteria_realm::RealmDemuxUdpSocket>> = None;
    for bs in bound_sockets {
        let bound_addr = bs.socket.local_addr().unwrap_or(bs.local_addr);
        let acl = bs.access_control;
        let base = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, bs.socket)?;
        let filtered = crate::quic_socket::wrap_abstract_udp_socket(base, socket_quic_general);
        let under_obfs: Arc<dyn quinn::AsyncUdpSocket> = if has_realm {
            let demux = crate::hysteria_realm::RealmDemuxUdpSocket::wrap(filtered);
            if realm_demux.is_none() {
                realm_demux = Some(Arc::clone(&demux));
            }
            demux
        } else {
            filtered
        };
        let obfs = ObfsUdpSocket::wrap_if_configured(under_obfs, prepared.plan.obfs())?;
        let tracked: Arc<dyn quinn::AsyncUdpSocket> = PerListenUdpSocket::new(
            obfs,
            bound_addr,
            acl,
            Arc::clone(&prepared.listen_tracker),
            prepared.ech_cache.clone(),
        );
        wrapped_sockets.push(tracked);
    }

    let combined_socket = MultiSocketUdpAdapter::wrap(wrapped_sockets, reset_key);
    let mut tls_cfg = (*prepared.tls.current_config()).clone();
    tls_cfg.max_early_data_size = 0;
    if tls_cfg.alpn_protocols.is_empty() {
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    }
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| io::Error::other(format!("Hysteria 2 QUIC TLS config error: {e}")))?;
    let mut default_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let initial_strategy = initial_server_strategy(&prepared.plan);
    let (base_transport, per_conn_cost) = build_server_transport_config(
        prepared,
        initial_strategy,
        services.max_streams_per_connection,
    )
    .0;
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
    let _ = (services, max_active_sessions);
    Ok((endpoint, primary_acl, per_conn_cost, realm_demux))
}

fn initial_server_strategy(plan: &NativeHysteria2InboundPlan) -> CongestionStrategy {
    match plan.congestion() {
        NativeQuicCongestion::Brutal {
            up_mbps,
            disable_loss_compensation,
        } if up_mbps.get() > 0 => CongestionStrategy::Brutal {
            target_bps: mbps_to_bps(up_mbps.get()).saturating_mul(8),
            disable_loss_compensation,
        },
        NativeQuicCongestion::Bbr {
            profile,
            initial_cwnd_packets,
        } => {
            let mapped = match profile {
                weneed_config_adapter::NativeBbrProfile::Standard => BbrProfile::Standard,
                weneed_config_adapter::NativeBbrProfile::Conservative => BbrProfile::Conservative,
                weneed_config_adapter::NativeBbrProfile::Aggressive => BbrProfile::Aggressive,
            };
            CongestionStrategy::Bbr(ProfiledBbrConfig::new(mapped, initial_cwnd_packets.get()))
        }
        NativeQuicCongestion::Cubic => CongestionStrategy::Cubic {
            initial_cwnd_packets: None,
        },
        NativeQuicCongestion::Reno => CongestionStrategy::NewReno {
            initial_cwnd_packets: None,
        },
        NativeQuicCongestion::Brutal { .. } => CongestionStrategy::Bbr(ProfiledBbrConfig::default()),
    }
}

fn effective_stream_limit(local_max: u32, global_max: u32) -> u32 {
    match (local_max, global_max) {
        (0, 0) => 1,
        (0, g) => g,
        (l, 0) => l,
        (l, g) => l.min(g),
    }
}

fn build_server_transport_config(
    prepared: &PreparedHysteria2Inbound,
    initial_strategy: CongestionStrategy,
    global_max_streams_per_conn: u32,
) -> ((quinn::TransportConfig, u64), SwitchableCongestionHandle) {
    let q = prepared.plan.quic();
    let stream_limit = effective_stream_limit(q.max_incoming_streams, global_max_streams_per_conn);
    let (factory, cc_handle) = SwitchableCongestionFactory::new(initial_strategy);
    let (mut transport, windows) = build_transport_windows(&QuicTransportSpec {
        congestion: &prepared.plan.congestion(),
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
        max_concurrent_uni_streams: Some(64),
        congestion_override: Some(factory),
    });
    let cost = weneed_quic_transport::runtime::configure_datagram_budget(
        &mut transport, windows, prepared.plan.datagram_queues(),
    );
    ((transport, cost), cc_handle)
}

fn select_per_conn_tls_config(
    prepared: &PreparedHysteria2Inbound,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    raw_hello: Option<&[u8]>,
) -> rustls::ServerConfig {
    let base_tls = weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello(
        &prepared.tls.config,
        raw_hello,
    );
    let mut per_conn_tls = (*base_tls).clone();
    per_conn_tls.max_early_data_size = 0;
    if per_conn_tls.alpn_protocols.is_empty() {
        per_conn_tls.alpn_protocols = vec![b"h3".to_vec()];
    }
    per_conn_tls.cert_resolver = Arc::new(ScopedAddrCertResolver {
        inner: Arc::clone(&base_tls.cert_resolver),
        peer_ip,
        local_ip,
    });
    per_conn_tls
}

fn build_per_conn_server_config(
    prepared: &PreparedHysteria2Inbound,
    quic_crypto: &Arc<dyn quinn::crypto::ServerConfig>,
    peer_addr: SocketAddr,
    origin: &ListenPacketOrigin,
    raw_hello: Option<&[u8]>,
    services: &InboundServices,
    max_pending_handshakes: usize,
) -> (quinn::ServerConfig, SwitchableCongestionHandle) {
    let per_conn_tls =
        select_per_conn_tls_config(prepared, Some(peer_addr.ip()), origin.local_ip, raw_hello);
    let per_conn_crypto: Arc<dyn quinn::crypto::ServerConfig> =
        match quinn::crypto::rustls::QuicServerConfig::try_from(per_conn_tls) {
            Ok(c) => Arc::new(c),
            Err(_) => Arc::clone(quic_crypto),
        };

    let ((transport, _), cc_handle) = build_server_transport_config(
        prepared,
        initial_server_strategy(&prepared.plan),
        services.max_streams_per_connection,
    );
    let mut per_conn_cfg = quinn::ServerConfig::with_crypto(per_conn_crypto);
    per_conn_cfg.transport_config(Arc::new(transport));
    per_conn_cfg.max_incoming(max_pending_handshakes.max(1));
    per_conn_cfg.validate_migrated_peer_address(true);
    let policy_acl = origin.acl.clone();
    let policy_per_ip = Arc::clone(&services.resource_budgets.per_ip);
    per_conn_cfg.peer_address_policy(move |peer| {
        policy_acl
            .as_ref()
            .is_none_or(|acl| acl.allows(peer.ip()))
            && policy_per_ip.has_room(peer.ip())
    });
    (per_conn_cfg, cc_handle)
}

fn spawn_realm_agent_task(
    prepared: &PreparedHysteria2Inbound,
    realm_demux: Option<Arc<crate::hysteria_realm::RealmDemuxUdpSocket>>,
    local_addr: SocketAddr,
    services: &Arc<InboundServices>,
    accept_stop: &CancellationToken,
    realm_stop: &CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    let (realm_plan, demux) = (prepared.plan.realm().cloned()?, realm_demux?);
    let r_stop = realm_stop.clone();
    let r_admission = accept_stop.clone();
    let r_svc = Arc::clone(services);
    Some(tokio::spawn(async move {
        tokio::select! {
            () = r_admission.cancelled() => {},
            () = run_realm_server_agent(realm_plan, demux, local_addr, r_svc, r_stop) => {},
        }
    }))
}

async fn drain_hysteria2_endpoint(
    endpoint: &quinn::Endpoint,
    realm_stop: &CancellationToken,
    realm_task: Option<tokio::task::JoinHandle<()>>,
    tasks: &mut JoinSet<()>,
) {
    realm_stop.cancel();
    if let Some(mut handle) = realm_task
        && tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .is_err()
    {
        handle.abort();
        let _ = handle.await;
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

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Public QUIC/H3 inbound runner signature matches CoreHost listener dispatch and coordinates ECH selection + session budgets"
)]
pub async fn run_hysteria2_endpoint(
    prepared: Arc<PreparedHysteria2Inbound>,
    endpoint: quinn::Endpoint,
    primary_acl: Option<Arc<InboundAccessControl>>,
    per_conn_cost: u64,
    local_addr: SocketAddr,
    services: Arc<InboundServices>,
    listener_budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    max_active_sessions: usize,
    max_pending_handshakes: usize,
    memory_budget: Arc<QuicMemoryBudget>,
    realm_demux: Option<Arc<crate::hysteria_realm::RealmDemuxUdpSocket>>,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let mut tls_cfg = (*prepared.tls.current_config()).clone();
    tls_cfg.max_early_data_size = 0;
    if tls_cfg.alpn_protocols.is_empty() {
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    }
    let Ok(quic_crypto) = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg) else {
        endpoint.close(CLOSE_ERR_CODE_OK.into(), b"tls error");
        return;
    };
    let quic_crypto: Arc<dyn quinn::crypto::ServerConfig> = Arc::new(quic_crypto);

    let realm_stop = CancellationToken::new();
    let realm_task = spawn_realm_agent_task(
        &prepared,
        realm_demux,
        local_addr,
        &services,
        &accept_stop,
        &realm_stop,
    );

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
                let Some(mem_guard) = memory_budget.admit(per_conn_cost, "hysteria2", "server", &prepared.tag) else {
                    incoming.refuse();
                    continue;
                };

                let orig_dcid = incoming.orig_dst_cid();
                let maybe_hello = match prepared.ech_cache.as_ref() {
                    Some(cache) => cache.try_take_or_waiter(peer_addr, orig_dcid.as_ref()),
                    None => Ok(None),
                };

                let Some(activity) = services.registry.admit_ingress(&accept_stop) else {
                    incoming.refuse();
                    continue;
                };
                active_connections.fetch_add(1, Ordering::AcqRel);
                let active_ref = Arc::clone(&active_connections);
                let prep_c = Arc::clone(&prepared);
                let svc_c = Arc::clone(&services);
                let lb_c = Arc::clone(&listener_budget);
                let conn_stop = stop.clone();
                let conn_acl = origin.acl.clone();
                let conn_local_addr = origin.local_addr;

                match maybe_hello {
                    Ok(raw_hello) => {
                        let (per_conn_cfg, cc_handle) = build_per_conn_server_config(
                            &prepared,
                            &quic_crypto,
                            peer_addr,
                            &origin,
                            raw_hello.as_deref(),
                            &services,
                            max_pending_handshakes,
                        );
                        let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) else {
                            active_connections.fetch_sub(1, Ordering::AcqRel);
                            drop(mem_guard);
                            continue;
                        };
                        tasks.spawn(async move {
                            let _activity = activity;
                            let _conn_count = ActiveCountGuard(active_ref);
                            let _mem_guard = mem_guard;
                            serve_hy2_connection(
                                connecting,
                                peer_addr,
                                conn_local_addr,
                                conn_acl,
                                prep_c,
                                svc_c,
                                lb_c,
                                cc_handle,
                                conn_stop,
                            )
                            .await;
                        });
                    }
                    Err(_waiter) => {
                        let quic_crypto_c = Arc::clone(&quic_crypto);
                        let dcid_vec = orig_dcid.as_ref().to_vec();
                        tasks.spawn(async move {
                            let _activity = activity;
                            let _conn_count = ActiveCountGuard(active_ref);
                            let _mem_guard = mem_guard;
                            let raw_hello = if let Some(cache) = prep_c.ech_cache.as_ref() {
                                cache
                                    .wait_for_client_hello(
                                        peer_addr,
                                        &dcid_vec,
                                        Duration::from_millis(150),
                                        &conn_stop,
                                    )
                                    .await
                            } else {
                                None
                            };
                            let (per_conn_cfg, cc_handle) = build_per_conn_server_config(
                                &prep_c,
                                &quic_crypto_c,
                                peer_addr,
                                &origin,
                                raw_hello.as_deref(),
                                &svc_c,
                                max_pending_handshakes,
                            );
                            let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) else {
                                return;
                            };
                            serve_hy2_connection(
                                connecting,
                                peer_addr,
                                conn_local_addr,
                                conn_acl,
                                prep_c,
                                svc_c,
                                lb_c,
                                cc_handle,
                                conn_stop,
                            )
                            .await;
                        });
                    }
                }
                while tasks.try_join_next().is_some() {}
            }
        }
    }

    drain_hysteria2_endpoint(&endpoint, &realm_stop, realm_task, &mut tasks).await;
}

#[derive(Clone, Copy)]
struct RealmAgentEnv<'a> {
    realm: &'a weneed_config_adapter::NativeHysteria2RealmPlan,
    demux: &'a Arc<crate::hysteria_realm::RealmDemuxUdpSocket>,
    http_client: &'a crate::hysteria_realm::RealmHttpClient,
    local_addr: SocketAddr,
    mapped_addr: Option<SocketAddr>,
    services: &'a InboundServices,
    stop: &'a CancellationToken,
}

async fn sleep_or_stop(backoff: &mut Duration, stop: &CancellationToken) -> bool {
    let stopped = tokio::select! {
        () = stop.cancelled() => true,
        () = tokio::time::sleep(*backoff) => false,
    };
    *backoff = (*backoff * 2).min(Duration::from_secs(10));
    stopped
}

async fn handle_realm_punch_event(
    env: &RealmAgentEnv<'_>,
    session_id: &str,
    data: &str,
    cached_addrs: &mut Vec<String>,
    punch_tasks: &mut JoinSet<()>,
) {
    let Ok(payload) = crate::hysteria_realm::RealmPunchPayload::from_json_slice(data.as_bytes())
    else {
        return;
    };
    let (Some(nonce_bytes), Some(obfs_bytes)) = (
        crate::hysteria_realm::decode_hex_exact::<16>(&payload.nonce),
        crate::hysteria_realm::decode_hex_exact::<32>(&payload.obfs),
    ) else {
        return;
    };
    let peer_addrs: Vec<SocketAddr> = payload
        .addresses
        .iter()
        .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
        .collect();
    let punch_timeout = Duration::from_secs(env.realm.punch_timeout_secs());
    // CRITICAL ORDER: register (nonce, obfs) BEFORE posting /connects/{nonce}
    let mut punch_reg = env.demux.register_punch(
        nonce_bytes,
        obfs_bytes,
        punch_timeout + Duration::from_secs(5),
    );
    let fresh = discover_realm_server_addrs(
        env.realm,
        env.demux,
        env.local_addr,
        env.mapped_addr,
        env.services,
        Duration::from_millis(750).min(Duration::from_secs(env.realm.stun_timeout_secs())),
        env.stop,
    )
    .await;
    let reply_addrs = if fresh.is_empty() {
        cached_addrs.clone()
    } else {
        cached_addrs.clone_from(&fresh);
        fresh
    };
    if env
        .http_client
        .connect_reply(
            env.realm.realm_id(),
            session_id,
            &payload.nonce,
            &reply_addrs,
            env.stop,
        )
        .await
        .is_ok()
    {
        let demux_c = Arc::clone(env.demux);
        let ip_mode = env.realm.ip_mode();
        let stop_c = env.stop.clone();
        let locals = [env.local_addr];
        let cands = crate::hysteria_realm::candidate_punch_addrs(&locals, &peer_addrs, ip_mode);
        punch_tasks.spawn(async move {
            let _ = crate::hysteria_realm::run_punch_exchange(
                &demux_c,
                &mut punch_reg,
                &cands,
                &nonce_bytes,
                &obfs_bytes,
                punch_timeout,
                &stop_c,
            )
            .await;
            punch_reg.keep_grace_window(Duration::from_secs(10));
        });
    } else {
        punch_reg.keep_grace_window(Duration::from_secs(1));
    }
    while punch_tasks.try_join_next().is_some() {}
}

async fn run_realm_sse_session(
    env_base: &RealmAgentEnv<'_>,
    port_map: Option<&crate::hysteria_realm::PortMappingGuard>,
    session_id: &str,
    ttl: u64,
    mut sse: crate::hysteria_realm::http_client::RealmSseStream,
    mut cached_addrs: Vec<String>,
) {
    let hb_secs = env_base
        .realm
        .heartbeat_interval_secs()
        .unwrap_or_else(|| (ttl / 2).clamp(5, 30))
        .max(1);
    let mut hb_tick = tokio::time::interval(Duration::from_secs(hb_secs));
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    hb_tick.tick().await;

    let mut punch_tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = env_base.stop.cancelled() => break,
            _ = hb_tick.tick() => {
                let fresh = discover_realm_server_addrs(
                    env_base.realm,
                    env_base.demux,
                    env_base.local_addr,
                    port_map.and_then(crate::hysteria_realm::PortMappingGuard::mapped_addr),
                    env_base.services,
                    Duration::from_millis(900)
                        .min(Duration::from_secs(env_base.realm.stun_timeout_secs())),
                    env_base.stop,
                )
                .await;
                let report_addrs = if fresh.is_empty() {
                    cached_addrs.clone()
                } else {
                    cached_addrs.clone_from(&fresh);
                    fresh
                };
                if env_base
                    .http_client
                    .heartbeat(
                        env_base.realm.realm_id(),
                        session_id,
                        Some(&report_addrs),
                        env_base.stop,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ev = sse.next_event(env_base.stop) => {
                match ev {
                    Ok(Some(crate::hysteria_realm::RealmSseEvent { event, data })) => {
                        if event == "punch" {
                            let env = RealmAgentEnv {
                                mapped_addr: port_map
                                    .and_then(crate::hysteria_realm::PortMappingGuard::mapped_addr),
                                ..*env_base
                            };
                            handle_realm_punch_event(
                                &env,
                                session_id,
                                &data,
                                &mut cached_addrs,
                                &mut punch_tasks,
                            )
                            .await;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }

    punch_tasks.abort_all();
    while punch_tasks.join_next().await.is_some() {}
}

#[allow(
    clippy::too_many_lines,
    reason = "Coordinates Hysteria Realm UDP demux, registration, punch relays, and port-mapping lifecycle"
)]
async fn run_realm_server_agent(
    realm: weneed_config_adapter::NativeHysteria2RealmPlan,
    demux: Arc<crate::hysteria_realm::RealmDemuxUdpSocket>,
    local_addr: SocketAddr,
    services: Arc<InboundServices>,
    stop: CancellationToken,
) {
    let Ok(http_client) = crate::hysteria_realm::RealmHttpClient::new(
        realm.clone(),
        services.platform.clone(),
        Some(services.resolution_backend.clone()),
        Arc::clone(&services.selector),
        Some(Arc::clone(&services.tcp_dispatcher)),
    ) else {
        return;
    };

    let mut port_map = Some(
        crate::hysteria_realm::PortMappingGuard::start(
            realm.port_mapping(),
            local_addr,
            services.platform.clone(),
            stop.clone(),
        )
        .await,
    );

    let mut backoff = Duration::from_secs(1);
    while !stop.is_cancelled() {
        let mapped_addr = port_map
            .as_ref()
            .and_then(crate::hysteria_realm::PortMappingGuard::mapped_addr);
        let discovered = discover_realm_server_addrs(
            &realm,
            &demux,
            local_addr,
            mapped_addr,
            &services,
            Duration::from_secs(realm.stun_timeout_secs()),
            &stop,
        )
        .await;
        if stop.is_cancelled() {
            break;
        }
        if discovered.is_empty() {
            if sleep_or_stop(&mut backoff, &stop).await {
                break;
            }
            continue;
        }

        let Ok(reg) = http_client
            .register(realm.realm_id(), &discovered, &stop)
            .await
        else {
            if sleep_or_stop(&mut backoff, &stop).await {
                break;
            }
            continue;
        };
        backoff = Duration::from_secs(1);

        let Ok(sse) = http_client
            .open_events_sse(realm.realm_id(), &reg.session_id, &stop)
            .await
        else {
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                http_client.deregister(
                    realm.realm_id(),
                    &reg.session_id,
                    &CancellationToken::new(),
                ),
            )
            .await;
            if sleep_or_stop(&mut backoff, &stop).await {
                break;
            }
            continue;
        };

        let env_base = RealmAgentEnv {
            realm: &realm,
            demux: &demux,
            http_client: &http_client,
            local_addr,
            mapped_addr,
            services: &services,
            stop: &stop,
        };
        run_realm_sse_session(
            &env_base,
            port_map.as_ref(),
            &reg.session_id,
            reg.ttl,
            sse,
            discovered,
        )
        .await;

        let _ = tokio::time::timeout(
            Duration::from_millis(900),
            http_client.deregister(
                realm.realm_id(),
                &reg.session_id,
                &CancellationToken::new(),
            ),
        )
        .await;
    }

    if let Some(pm) = port_map.take() {
        pm.shutdown().await;
    }
}

async fn discover_realm_server_addrs(
    realm: &weneed_config_adapter::NativeHysteria2RealmPlan,
    demux: &Arc<crate::hysteria_realm::RealmDemuxUdpSocket>,
    local_addr: SocketAddr,
    mapped_addr: Option<SocketAddr>,
    services: &InboundServices,
    timeout: Duration,
    stop: &CancellationToken,
) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let targets = crate::hysteria_realm::resolve_stun_targets(
        realm.stun_servers(),
        realm.ip_mode(),
        Some(&services.resolution_backend),
        &services.selector,
        realm.domain_resolver(),
        deadline,
        stop,
    )
    .await;
    let mut addrs = crate::hysteria_realm::discover_stun_addresses(
        demux,
        &targets,
        realm.ip_mode(),
        timeout,
        false,
        stop,
    )
    .await;
    if let Some(ext) = mapped_addr
        && ext.port() != 0
        && crate::hysteria_realm::stun::ip_mode_matches_ip(realm.ip_mode(), ext.ip())
        && !addrs.contains(&ext)
    {
        addrs.push(ext);
    }
    if addrs.is_empty()
        && local_addr.port() != 0
        && !local_addr.ip().is_unspecified()
        && crate::hysteria_realm::stun::ip_mode_matches_ip(realm.ip_mode(), local_addr.ip())
    {
        addrs.push(local_addr);
    }
    addrs.truncate(8);
    addrs.into_iter().map(|a| a.to_string()).collect()
}

struct ActiveCountGuard(Arc<AtomicUsize>);
impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Coordinates QUIC accept, mTLS admission, H3 auth/masquerade, policy guard, TCP/UDP/uni loops, and revocation"
)]
async fn serve_hy2_connection(
    connecting: quinn::Connecting,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    acl: Option<Arc<InboundAccessControl>>,
    prepared: Arc<PreparedHysteria2Inbound>,
    services: Arc<InboundServices>,
    listener_budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    cc_handle: SwitchableCongestionHandle,
    stop: CancellationToken,
) {
    let hs_timeout = resolve_hy2_handshake_timeout(&prepared, &services);

    let conn = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        res = tokio::time::timeout(hs_timeout, connecting) => match res {
            Ok(Ok(conn)) => conn,
            _ => return,
        },
    };
    let admitted_ip = conn.remote_address().ip().to_canonical();
    let Some(session_permit) = services
        .resource_budgets
        .admit_outer_inbound(&listener_budget, Some(admitted_ip))
    else {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"connection limit reached");
        return;
    };

    let peer_certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .map(|certs| (*certs).clone());
    let Ok(client_admission) = prepared.tls.client_admission(peer_certs.as_deref()) else {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"client cert rejected");
        return;
    };
    if !client_admission.allows_request() {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"client cert expired");
        return;
    }

    let Ok(mut h3_conn) = h3::server::builder()
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
    else {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"h3 setup failed");
        return;
    };

    #[cfg(feature = "udp-relay")]
    let udp_advertised = prepared.plan.udp_relay() && services.udp_dispatcher.is_some();
    #[cfg(not(feature = "udp-relay"))]
    let udp_advertised = false;

    let Ok(Some(auth_user)) = authenticate_or_masquerade(
        &mut h3_conn,
        &prepared,
        peer_addr,
        udp_advertised,
        &cc_handle,
        &services,
        &stop,
    )
    .await
    else {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"");
        return;
    };

    // Keep h3_conn alive (never drop or call accept() again) while raw QUIC
    // bi-streams and RFC 9221 datagrams own the rest of the connection lifetime;
    // run_server_uni_loop retains any delayed client H3 critical uni-streams
    // that arrive after auth so the client never sees H3_CLOSED_CRITICAL_STREAM.
    let _keep_h3_alive = h3_conn;

    let dispatcher = Arc::clone(&services.tcp_dispatcher);
    let Ok(admitted) = dispatcher.admit_mux_carrier_policy(
        Some(&prepared.tag),
        Some((&auth_user.account_id, &auth_user.control)),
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
            network: "hysteria2",
            source: Some(peer_addr),
            target: "hysteria2-session".into(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    let session_cancel = CancellationToken::new();
    let policy_watch = admitted_policy.as_ref().map(|p| p.watch());

    let ctx = Arc::new(Hy2SessionContext {
        inbound_tag: prepared.tag.clone(),
        identity: Arc::clone(&prepared.identity),
        #[cfg(feature = "udp-relay")]
        udp_nat: prepared.plan.udp_nat(),
        local_addr,
        acl: acl.clone(),
        client_admission: client_admission.clone(),
        auth_user: auth_user.clone(),
        admitted_policy,
        services: Arc::clone(&services),
        session_permit: Mutex::new(session_permit),
    });

    let tcp_conn = conn.clone();
    let tcp_ctx = Arc::clone(&ctx);
    let tcp_cancel = session_cancel.clone();
    let max_streams = effective_stream_limit(
        prepared.plan.quic().max_incoming_streams,
        services.max_streams_per_connection,
    ) as usize;
    let tcp_fut = run_server_tcp_loop(tcp_conn, tcp_ctx, max_streams, tcp_cancel);

    #[cfg(feature = "udp-relay")]
    let udp_fut = {
        let udp_conn = conn.clone();
        let udp_ctx = Arc::clone(&ctx);
        let explicit_udp_idle = prepared
            .plan
            .explicit_udp_idle_timeout_secs()
            .map(|s| Some(Duration::from_secs(s)));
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
        let udp_cancel = session_cancel.clone();
        async move {
            if udp_advertised {
                run_server_udp_loop(
                    udp_conn,
                    udp_ctx,
                    udp_idle_base,
                    explicit_udp_idle,
                    udp_cancel,
                )
                .await;
            } else {
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(feature = "udp-relay"))]
    let udp_fut = std::future::pending::<()>();

    let uni_conn = conn.clone();
    let uni_cancel = session_cancel.clone();
    let uni_fut = run_server_uni_loop(uni_conn, uni_cancel);

    let revoke_fut = async {
        let mut recheck_tick = tokio::time::interval(Duration::from_secs(2));
        recheck_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        recheck_tick.tick().await;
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
                () = stop.cancelled() => break,
                () = auth_user.account_cancel.cancelled() => break,
                () = stats_kick.cancelled() => break,
                () = &mut mtls_wait, if mtls_monitoring => break,
                () = async {
                    match &policy_watch {
                        Some(watch) => watch.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => break,
                _ = recheck_tick.tick() => {
                    if ctx.current_peer_admitted(&conn).is_none() {
                        break;
                    }
                }
            }
        }
        session_cancel.cancel();
        conn.close(CLOSE_ERR_CODE_OK.into(), b"");
    };

    tokio::select! {
        biased;
        () = revoke_fut => {}
        () = async {
            tokio::join!(tcp_fut, udp_fut, uni_fut);
        } => {}
    }
    session_cancel.cancel();
}

async fn authenticate_or_masquerade(
    h3_conn: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
    prepared: &PreparedHysteria2Inbound,
    peer_addr: SocketAddr,
    udp_advertised: bool,
    cc_handle: &SwitchableCongestionHandle,
    services: &InboundServices,
    stop: &CancellationToken,
) -> Result<Option<Hysteria2AuthenticatedUser>, ()> {
    let mut deadline = Instant::now() + UNATTENDED_MASQ_IDLE_TIMEOUT;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(None),
            () = tokio::time::sleep_until(deadline.into()) => return Ok(None),
            res = h3_conn.accept() => res,
        };
        let Ok(Some(resolver)) = accepted else {
            return Ok(None);
        };
        let Ok((req, mut stream)) = resolver.resolve_request().await else {
            return Err(());
        };
        let is_auth_endpoint = *req.method() == Method::POST
            && req.uri().path() == AUTH_PATH
            && req
                .uri()
                .authority()
                .is_none_or(|a| a.host().eq_ignore_ascii_case("hysteria"));

        if is_auth_endpoint {
            let auth_hdr = req
                .headers()
                .get(HEADER_AUTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if let Hysteria2AuthOutcome::Authenticated(user) =
                prepared.runtime.verify_auth(auth_hdr)
            {
                let client_cc_rx = req
                    .headers()
                    .get(HEADER_CC_RX)
                    .and_then(|v| v.to_str().ok());
                let server_rx_hdr = negotiate_server_cc(&prepared.plan, client_cc_rx, cc_handle);
                let mut builder = Response::builder()
                    .status(StatusCode::from_u16(AUTH_RESPONSE_STATUS).unwrap_or(StatusCode::OK))
                    .header(HEADER_UDP, if udp_advertised { "true" } else { "false" })
                    .header(HEADER_CC_RX, server_rx_hdr)
                    .header(HEADER_PADDING, random_padding_ascii(64, 256));
                if let Some(headers) = builder.headers_mut() {
                    let _ = headers;
                }
                let resp = builder.body(()).map_err(|_| ())?;
                stream.send_response(resp).await.map_err(|_| ())?;
                stream.finish().await.map_err(|_| ())?;
                return Ok(Some(user));
            }
        }

        let mut req_body = Vec::new();
        while let Ok(Some(mut chunk)) = stream.recv_data().await {
            use bytes::Buf as _;
            while chunk.has_remaining() {
                let s = chunk.chunk();
                let take = (DEFAULT_MASQ_BODY_CAP.saturating_sub(req_body.len())).min(s.len());
                if let Some(slice) = s.get(..take) {
                    req_body.extend_from_slice(slice);
                }
                let adv = s.len();
                chunk.advance(adv);
            }
        }
        let masq = prepared
            .masquerade
            .respond(
                req.method(),
                req.uri(),
                req.headers(),
                &req_body,
                peer_addr,
                Some((&services.platform, &services.resolution_backend)),
            )
            .await;
        let mut resp_builder = Response::builder().status(masq.status);
        for (name, val) in &masq.headers {
            if let Ok(v) = HeaderValue::from_bytes(val.as_bytes()) {
                resp_builder = resp_builder.header(name, v);
            }
        }
        let Ok(resp) = resp_builder.body(()) else {
            return Err(());
        };
        if stream.send_response(resp).await.is_err() {
            return Err(());
        }
        if !masq.body.is_empty() && stream.send_data(masq.body).await.is_err() {
            return Err(());
        }
        let _ = stream.finish().await;
        deadline = Instant::now() + UNATTENDED_MASQ_IDLE_TIMEOUT;
    }
}

fn resolve_hy2_handshake_timeout_from_parts(
    security_timeout_secs: Option<u64>,
    inherited_timeout: Option<Duration>,
) -> Duration {
    security_timeout_secs
        .map(Duration::from_secs)
        .or(inherited_timeout)
        .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT)
}

fn resolve_hy2_handshake_timeout(
    prepared: &PreparedHysteria2Inbound,
    services: &InboundServices,
) -> Duration {
    resolve_hy2_handshake_timeout_from_parts(
        prepared.plan.handshake_timeout_secs(),
        services
            .tcp_dispatcher
            .inbound_handshake_timeout(Some(&prepared.tag)),
    )
}

fn select_server_cc_strategy(
    plan: &NativeHysteria2InboundPlan,
    client_cc_rx_hdr: Option<&str>,
) -> (CongestionStrategy, String) {
    let client_rx_bytes = parse_cc_rx_header(client_cc_rx_hdr).unwrap_or(0);
    if plan.ignore_client_bandwidth() {
        return (initial_server_strategy(plan), "auto".to_owned());
    }
    let server_max_tx_bytes = mbps_to_bps(plan.up_mbps());
    let actual_tx_bytes = if client_rx_bytes == 0 {
        0
    } else if server_max_tx_bytes > 0 && client_rx_bytes > server_max_tx_bytes {
        server_max_tx_bytes
    } else {
        client_rx_bytes
    };
    let strategy = if actual_tx_bytes > 0 {
        CongestionStrategy::Brutal {
            target_bps: actual_tx_bytes.saturating_mul(8),
            disable_loss_compensation: plan.disable_loss_compensation(),
        }
    } else {
        match plan.congestion() {
            NativeQuicCongestion::Cubic => CongestionStrategy::Cubic {
                initial_cwnd_packets: None,
            },
            NativeQuicCongestion::Reno => CongestionStrategy::NewReno {
                initial_cwnd_packets: None,
            },
            NativeQuicCongestion::Bbr {
                profile,
                initial_cwnd_packets,
            } => {
                let mapped = match profile {
                    weneed_config_adapter::NativeBbrProfile::Standard => BbrProfile::Standard,
                    weneed_config_adapter::NativeBbrProfile::Conservative => {
                        BbrProfile::Conservative
                    }
                    weneed_config_adapter::NativeBbrProfile::Aggressive => BbrProfile::Aggressive,
                };
                CongestionStrategy::Bbr(ProfiledBbrConfig::new(mapped, initial_cwnd_packets.get()))
            }
            NativeQuicCongestion::Brutal { .. } => {
                CongestionStrategy::Bbr(ProfiledBbrConfig::default())
            }
        }
    };
    let down_bytes = mbps_to_bps(plan.down_mbps());
    (strategy, down_bytes.to_string())
}

fn negotiate_server_cc(
    plan: &NativeHysteria2InboundPlan,
    client_cc_rx_hdr: Option<&str>,
    cc_handle: &SwitchableCongestionHandle,
) -> String {
    let (strategy, rx_hdr) = select_server_cc_strategy(plan, client_cc_rx_hdr);
    cc_handle.switch_to(strategy);
    rx_hdr
}

struct Hy2SessionContext {
    inbound_tag: Box<str>,
    identity: Arc<InboundIdentity>,
    #[cfg(feature = "udp-relay")]
    udp_nat: weneed_config_adapter::NativeTunUdpNatPlan,
    local_addr: SocketAddr,
    acl: Option<Arc<InboundAccessControl>>,
    client_admission: ClientCertificateAdmission,
    auth_user: Hysteria2AuthenticatedUser,
    admitted_policy: Option<Arc<AdmittedPolicySession>>,
    services: Arc<InboundServices>,
    session_permit: Mutex<weneed_platform_net::connection_budget::InboundSessionPermit>,
}

impl Hy2SessionContext {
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

const fn critical_h3_uni_slot(stream_type: u64) -> Option<usize> {
    match stream_type {
        H3_UNI_STREAM_CONTROL => Some(0),
        H3_UNI_STREAM_QPACK_ENCODER => Some(1),
        H3_UNI_STREAM_QPACK_DECODER => Some(2),
        _ => None,
    }
}

async fn run_server_uni_loop(conn: quinn::Connection, cancel: CancellationToken) {
    let mut retained_critical: [Option<quinn::RecvStream>; 3] = [None, None, None];
    let mut classifiers: JoinSet<(quinn::RecvStream, Option<u64>)> = JoinSet::new();

    loop {
        let can_accept = classifiers.len() < MAX_PENDING_UNI_CLASSIFIERS;
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(joined) = classifiers.join_next(), if !classifiers.is_empty() => {
                if let Ok((mut recv, stream_type)) = joined {
                    if let Some(slot) = stream_type.and_then(critical_h3_uni_slot)
                        && let Some(entry) = retained_critical.get_mut(slot)
                        && entry.is_none()
                    {
                        *entry = Some(recv);
                    } else {
                        let _ = recv.stop(0u32.into());
                    }
                }
            }
            res = conn.accept_uni(), if can_accept => match res {
                Ok(mut recv) => {
                    let read_cancel = cancel.clone();
                    classifiers.spawn(async move {
                        let stream_type = tokio::select! {
                            biased;
                            () = read_cancel.cancelled() => None,
                            result = tokio::time::timeout(
                                UNI_STREAM_HEADER_READ_TIMEOUT,
                                read_varint(&mut recv),
                            ) => result.ok().and_then(Result::ok),
                        };
                        (recv, stream_type)
                    });
                }
                Err(_) => break,
            }
        }
    }

    classifiers.abort_all();
    while classifiers.join_next().await.is_some() {}
    drop(retained_critical);
}

async fn run_server_tcp_loop(
    conn: quinn::Connection,
    ctx: Arc<Hy2SessionContext>,
    max_streams: usize,
    cancel: CancellationToken,
) {
    let active_streams = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            accepted = conn.accept_bi() => {
                let Ok((send, recv)) = accepted else { break };
                let Some(current_peer) = ctx.current_peer_admitted(&conn) else {
                    let mut send = send;
                    let mut recv = recv;
                    let _ = send.reset(0u32.into());
                    let _ = recv.stop(0u32.into());
                    conn.close(CLOSE_ERR_CODE_OK.into(), b"acl or clientAuth rejected");
                    cancel.cancel();
                    break;
                };
                let prev = active_streams.fetch_add(1, Ordering::AcqRel);
                if prev >= max_streams.max(1) {
                    active_streams.fetch_sub(1, Ordering::AcqRel);
                    let mut send = send;
                    let _ = send.reset(0u32.into());
                    let mut recv = recv;
                    let _ = recv.stop(0u32.into());
                    continue;
                }
                let active_ref = Arc::clone(&active_streams);
                let sub_ctx = Arc::clone(&ctx);
                let sub_cancel = cancel.clone();
                tasks.spawn(async move {
                    let _guard = ActiveCountGuard(active_ref);
                    Box::pin(handle_hy2_tcp_stream(
                        send,
                        recv,
                        current_peer,
                        sub_ctx,
                        sub_cancel,
                    ))
                    .await;
                });
                while tasks.try_join_next().is_some() {}
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

struct Hy2SniffSource<'a> {
    recv: &'a mut quinn::RecvStream,
    send: &'a mut quinn::SendStream,
    replied: &'a mut bool,
    prefix: Vec<u8>,
    last_sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
}

impl crate::native_socks_transport::TcpSniffSource for Hy2SniffSource<'_> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, crate::TcpDispatchError>,
    > {
        Box::pin(async move {
            if !*self.replied {
                if write_tcp_response(self.send, true, "").await.is_err() {
                    return Err(crate::TcpDispatchError::Cancelled);
                }
                *self.replied = true;
            }
            let res = crate::native_socks_transport::sniff_buffered_reader(
                self.recv,
                &mut self.prefix,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await?;
            if let Some(ref matched) = res {
                self.last_sniff_protocol = Some(matched.protocol);
            }
            Ok(res)
        })
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Handles Hysteria 2 TCP request framing, route precheck, sniffing, and relay teardown"
)]
async fn handle_hy2_tcp_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer_addr: SocketAddr,
    ctx: Arc<Hy2SessionContext>,
    cancel: CancellationToken,
) {
    let setup_deadline = Instant::now() + ctx.services.establishment_timeout;
    let Ok(Ok(stream_type)) = tokio::select! (
        biased;
        () = cancel.cancelled() => return,
        res = tokio::time::timeout_at(setup_deadline.into(), read_varint(&mut recv)) => res,
    ) else {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    };
    if stream_type != FRAME_TYPE_TCP_REQUEST {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    }
    let Ok(Ok(dest_raw)) = tokio::select! (
        biased;
        () = cancel.cancelled() => return,
        res = tokio::time::timeout_at(setup_deadline.into(), read_tcp_request_after_type(&mut recv)) => res,
    ) else {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    };
    let Ok((host, port)) = parse_host_port(&dest_raw) else {
        let _ = write_tcp_response(&mut send, false, "invalid destination address").await;
        let _ = send.finish();
        return;
    };
    let sub_cancel = CancellationToken::new();
    let sub_policy = if let Some(parent) = ctx.admitted_policy.as_ref() {
        let Ok(guard) = parent.try_admit_substream(sub_cancel.clone()) else {
            let _ = write_tcp_response(&mut send, false, "connection limit reached").await;
            let _ = send.finish();
            let _ = recv.stop(0u32.into());
            return;
        };
        Some(guard)
    } else {
        None
    };
    let connect_host = match host {
        Host::Ip(ip) => SocksConnectHost::Ip(ip),
        Host::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    };
    let pending = PendingSocksConnect::for_inbound(
        connect_host,
        port,
        Vec::new(),
        Some(Arc::clone(&ctx.identity)),
        weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::Hysteria2,
                account_id: ctx.auth_user.account_id.clone(),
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
        let _ = write_tcp_response(&mut send, false, "address rejected").await;
        let _ = send.finish();
        return;
    }
    let mut replied = false;
    match dispatcher.precheck_static_route(&pending, Some(peer_addr), &cancel) {
        Ok(()) => {}
        Err(crate::TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            if write_tcp_response(&mut send, true, "").await.is_err() {
                let _ = send.reset(0u32.into());
                return;
            }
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
        Err(crate::TcpDispatchError::RouteDropped) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return;
        }
        Err(_) => {
            let _ = write_tcp_response(&mut send, false, "blocked by route").await;
            let _ = send.finish();
            return;
        }
    }

    let reg_guard = ctx.services.registry.register();
    let mut sniff_source = Hy2SniffSource {
        recv: &mut recv,
        send: &mut send,
        replied: &mut replied,
        prefix: Vec::new(),
        last_sniff_protocol: None,
    };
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
    let sniff_prefix = sniff_source.prefix;
    let sniff_protocol = sniff_source.last_sniff_protocol;
    let ready = match outcome {
        Ok(NativeDispatch::UploadReady(ready)) => ready,
        Err(crate::TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            if !replied && write_tcp_response(&mut send, true, "").await.is_err() {
                let _ = send.reset(0u32.into());
                return;
            }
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
        Err(crate::TcpDispatchError::RouteDropped) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return;
        }
        Ok(NativeDispatch::Blocked) | Err(crate::TcpDispatchError::RouteRejected) => {
            if !replied {
                let _ = write_tcp_response(&mut send, false, "blocked by route").await;
            }
            let _ = send.finish();
            return;
        }
        Err(_) => {
            if !replied {
                let _ = write_tcp_response(&mut send, false, "outbound dial failed").await;
            }
            let _ = send.finish();
            return;
        }
    };

    if !replied && write_tcp_response(&mut send, true, "").await.is_err() {
        let _ = send.reset(0u32.into());
        return;
    }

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
struct Hy2AdaptiveSession {
    tx: mpsc::Sender<(weneed_routing_core::Destination, Vec<u8>)>,
    pool: Arc<crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool>,
    cancel: CancellationToken,
}

#[cfg(feature = "udp-relay")]
fn format_hy2_reply_addr(dest: &weneed_routing_core::Destination) -> String {
    match dest.host() {
        weneed_routing_core::Host::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", dest.port()),
        weneed_routing_core::Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", dest.port()),
        weneed_routing_core::Host::Domain(dom) => format!("{}:{}", dom.as_str(), dest.port()),
    }
}

#[cfg(feature = "udp-relay")]
struct Hy2UdpRelayArgs {
    session_id: u32,
    rx: mpsc::Receiver<(weneed_routing_core::Destination, Vec<u8>)>,
    pool: Arc<crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool>,
    reply_rx: mpsc::Receiver<crate::adaptive_udp_nat_pool::AdaptiveUdpReply>,
    conn: quinn::Connection,
    ctx: Arc<Hy2SessionContext>,
    packet_id_gen: Arc<AtomicU16>,
    parent_cancel: CancellationToken,
    sess_cancel: CancellationToken,
    _sub_policy: Option<AdmittedPolicySession>,
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    clippy::option_option,
    reason = "UDP session spawn helper forwards context, NAT pool parameters, and 3-state explicit idle timeout (None=inherit, Some(None)=unlimited, Some(Some(d))=finite)"
)]
fn open_hy2_udp_session(
    session_id: u32,
    current_peer: SocketAddr,
    first_pkt: (weneed_routing_core::Destination, Vec<u8>),
    udp_dispatcher: &Arc<dyn crate::udp_hooks::UdpDispatcher>,
    conn: &quinn::Connection,
    ctx: &Arc<Hy2SessionContext>,
    udp_idle_base: Option<Duration>,
    explicit_udp_idle: Option<Option<Duration>>,
    packet_id_gen: &Arc<AtomicU16>,
    cancel: &CancellationToken,
    session_tasks: &mut JoinSet<()>,
) -> Option<Hy2AdaptiveSession> {
    let sess_cancel = CancellationToken::new();
    let sub_policy = match ctx.admitted_policy.as_ref() {
        Some(parent) => match parent.try_admit_substream(sess_cancel.clone()) {
            Ok(guard) => Some(guard),
            Err(_) => return None,
        },
        None => None,
    };
    let session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&ctx.services.resource_budgets),
        &ctx.inbound_tag,
        ctx.udp_nat,
    )
    .ok()?;
    let rate_limiter = sub_policy
        .as_ref()
        .or(ctx.admitted_policy.as_deref())
        .and_then(|p| p.rate_limiter().cloned());
    let (pool, reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            Arc::clone(udp_dispatcher),
            Some(Arc::clone(&ctx.services.resource_budgets)),
            Some(Arc::clone(&ctx.identity)),
            Some(current_peer),
            None,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Hysteria2,
                    account_id: ctx.auth_user.account_id.clone(),
                    name: ctx.auth_user.name.clone(),
                },
            ),
            ctx.udp_nat,
            sess_cancel.clone(),
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(Some(ctx.local_addr))
        .with_source_rewritten(false)
        .with_establishment_timeout(ctx.services.establishment_timeout)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, explicit_udp_idle),
    );
    let (tx, rx) = mpsc::channel::<(weneed_routing_core::Destination, Vec<u8>)>(64);
    let _ = tx.try_send(first_pkt);
    let relay_args = Hy2UdpRelayArgs {
        session_id,
        rx,
        pool: Arc::clone(&pool),
        reply_rx,
        conn: conn.clone(),
        ctx: Arc::clone(ctx),
        packet_id_gen: Arc::clone(packet_id_gen),
        parent_cancel: cancel.clone(),
        sess_cancel: sess_cancel.clone(),
        _sub_policy: sub_policy,
    };
    session_tasks.spawn(relay_server_udp_session(relay_args));
    Some(Hy2AdaptiveSession {
        tx,
        pool,
        cancel: sess_cancel,
    })
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::option_option,
    reason = "3-state explicit UDP idle timeout: None=inherit, Some(None)=unlimited (0s), Some(Some(d))=finite"
)]
async fn run_server_udp_loop(
    conn: quinn::Connection,
    ctx: Arc<Hy2SessionContext>,
    udp_idle_base: Option<Duration>,
    explicit_udp_idle: Option<Option<Duration>>,
    cancel: CancellationToken,
) {
    let Some(udp_dispatcher) = ctx.services.udp_dispatcher.as_ref().map(Arc::clone) else {
        std::future::pending::<()>().await;
        return;
    };
    let mut defrag = UdpDefragmenter::default();
    let mut sessions: HashMap<u32, Hy2AdaptiveSession> = HashMap::new();
    let mut session_tasks = JoinSet::new();
    let packet_id_gen = Arc::new(AtomicU16::new(1));
    let mut gc_tick = tokio::time::interval(Duration::from_secs(2));
    gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            joined = session_tasks.join_next(), if !session_tasks.is_empty() => {
                let _ = joined;
                sessions.retain(|_, entry| !entry.tx.is_closed() && !entry.cancel.is_cancelled());
            }
            _ = gc_tick.tick() => {
                sessions.retain(|_, entry| {
                    if entry.pool.is_session_idle_expired()
                        || entry.tx.is_closed()
                        || entry.cancel.is_cancelled()
                    {
                        entry.cancel.cancel();
                        false
                    } else {
                        true
                    }
                });
            }
            dgram = conn.read_datagram() => {
                let Ok(raw) = dgram else { break };
                let Some(current_peer) = ctx.current_peer_admitted(&conn) else {
                    conn.close(CLOSE_ERR_CODE_OK.into(), b"acl or clientAuth rejected");
                    cancel.cancel();
                    break;
                };
                let Ok(frame) = UdpDatagramFrame::decode(&raw) else { continue };
                let session_id = frame.session_id;
                let Some((addr_str, payload)) = defrag.feed(frame) else { continue };
                let Ok(dest) = parse_destination(&addr_str, Network::Udp) else { continue };

                if let Some(entry) = sessions.get_mut(&session_id) {
                    if !entry.tx.is_closed() && !entry.cancel.is_cancelled() {
                        let _ = entry.tx.try_send((dest, payload.to_vec()));
                        continue;
                    }
                    entry.cancel.cancel();
                    sessions.remove(&session_id);
                }

                if let Some(session) = open_hy2_udp_session(
                    session_id,
                    current_peer,
                    (dest, payload.to_vec()),
                    &udp_dispatcher,
                    &conn,
                    &ctx,
                    udp_idle_base,
                    explicit_udp_idle,
                    &packet_id_gen,
                    &cancel,
                    &mut session_tasks,
                ) {
                    sessions.insert(session_id, session);
                }
            }
        }
    }
    for (_, entry) in sessions.drain() {
        entry.cancel.cancel();
    }
    if tokio::time::timeout(Duration::from_secs(2), async {
        while session_tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        session_tasks.abort_all();
        while session_tasks.join_next().await.is_some() {}
    }
}

#[cfg(feature = "udp-relay")]
async fn relay_server_udp_session(args: Hy2UdpRelayArgs) {
    let Hy2UdpRelayArgs {
        session_id,
        mut rx,
        pool,
        mut reply_rx,
        conn,
        ctx,
        packet_id_gen,
        parent_cancel,
        sess_cancel,
        _sub_policy,
    } = args;
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();
    let max_dgram = conn
        .max_datagram_size()
        .unwrap_or(DEFAULT_MAX_DATAGRAM_FRAME_SIZE);
    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = parent_cancel.cancelled() => break,
            () = sess_cancel.cancelled() => break,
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
                let pid = packet_id_gen.fetch_add(1, Ordering::Relaxed);
                let reply_addr = format_hy2_reply_addr(&reply.source);
                let Ok(chunks) = encode_fragmented_udp(
                    session_id,
                    pid,
                    &reply_addr,
                    &reply.payload,
                    max_dgram,
                ) else {
                    continue;
                };
                for chunk in chunks {
                    if conn.send_datagram(chunk).is_err() {
                        break;
                    }
                }
            }
        }
    }
    sess_cancel.cancel();
    pool.close().await;
    let mut all_outbounds: std::collections::HashSet<usize> = up_totals.keys().copied().collect();
    all_outbounds.extend(down_totals.keys().copied());
    for outbound_idx in all_outbounds {
        let up_bytes = up_totals.get(&outbound_idx).copied().unwrap_or(0);
        let down_bytes = down_totals.get(&outbound_idx).copied().unwrap_or(0);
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
    }
}

#[cfg(test)]
mod tests {
    use super::{QuicWindowDefaults, effective_stream_limit};

    #[test]
    fn hysteria2_effective_stream_limit_applies_min_non_zero() {
        assert_eq!(effective_stream_limit(1024, 64), 64);
        assert_eq!(effective_stream_limit(32, 64), 32);
        assert_eq!(effective_stream_limit(1024, 0), 1024);
        assert_eq!(effective_stream_limit(0, 64), 64);
        assert_eq!(effective_stream_limit(0, 0), 1);
    }

    #[test]
    fn hysteria2_default_receive_windows_match_spec() {
        let server = QuicWindowDefaults::server();
        assert_eq!(server.init_stream, 1_048_576);
        assert_eq!(server.max_stream, 8_388_608);
        assert_eq!(server.init_conn, 2_621_440);
        assert_eq!(server.max_conn, 20_971_520);
        assert_eq!(
            server.max_stream,
            weneed_config_adapter::DEFAULT_HY2_STREAM_RECEIVE_WINDOW
        );
        assert_eq!(
            server.max_conn,
            weneed_config_adapter::DEFAULT_HY2_CONN_RECEIVE_WINDOW
        );

        let client = QuicWindowDefaults::client();
        assert_eq!(client.init_stream, 8_388_608);
        assert_eq!(client.max_stream, 8_388_608);
        assert_eq!(client.init_conn, 20_971_520);
        assert_eq!(client.max_conn, 20_971_520);
    }

    fn test_der_to_pem(label: &str, der: &[u8]) -> String {
        use base64ct::{Base64, Encoding as _};
        use std::fmt::Write as _;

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
    fn negotiate_server_cc_zero_rx_stays_adaptive_even_with_server_up_mbps() {
        use super::{BbrProfile, CongestionStrategy, select_server_cc_strategy};
        use weneed_config_adapter::{InboundProtocolPlan, parse_native_config_json};

        let (cert_pem, key_pem) = test_self_signed_pem("hy2-srv.test");
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14460},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "upMbps": 100,
                    "downMbps": 0,
                    "congestion": {"type": "cubic"}
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let InboundProtocolPlan::Hysteria2(plan) = parsed.inbounds()[0].protocol() else {
            panic!("expected hysteria2 inbound");
        };

        // Client sends Hysteria-CC-RX: 0 -> stay on adaptive Cubic, return "0" (not Brutal!).
        let (strategy, rx_hdr) = select_server_cc_strategy(plan, Some("0"));
        assert_eq!(rx_hdr, "0");
        assert!(matches!(strategy, CongestionStrategy::Cubic { .. }), "got {strategy:?}");

        // Missing header also stays adaptive.
        let (strategy_none, _) = select_server_cc_strategy(plan, None);
        assert!(matches!(strategy_none, CongestionStrategy::Cubic { .. }));

        // Positive client RX clamps against server upMbps (100 Mbps = 100_000_000 bps).
        let (strategy_brutal, _) = select_server_cc_strategy(plan, Some("25000000"));
        assert!(
            matches!(
                strategy_brutal,
                CongestionStrategy::Brutal {
                    target_bps: 100_000_000,
                    ..
                }
            ),
            "got {strategy_brutal:?}"
        );

        // Positive client RX below server upMbps uses client RX (20 Mbps = 2_500_000 B/s = 20_000_000 bps).
        let (strategy_client, _) = select_server_cc_strategy(plan, Some("2500000"));
        assert!(
            matches!(
                strategy_client,
                CongestionStrategy::Brutal {
                    target_bps: 20_000_000,
                    ..
                }
            ),
            "got {strategy_client:?}"
        );

        // ignoreClientBandwidth: true -> always adaptive + "auto".
        let cfg_ignore = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14461},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "ignoreClientBandwidth": true,
                    "congestion": {"type": "bbr", "bbrProfile": "aggressive", "initialCwndPackets": 48}
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed_ignore = parse_native_config_json(&cfg_ignore.to_string()).unwrap();
        let InboundProtocolPlan::Hysteria2(plan_ignore) = parsed_ignore.inbounds()[0].protocol() else {
            panic!("expected hysteria2 inbound");
        };
        let (strategy_ig, rx_ig) = select_server_cc_strategy(plan_ignore, Some("12500000"));
        assert_eq!(rx_ig, "auto");
        match strategy_ig {
            CongestionStrategy::Bbr(cfg) => {
                assert_eq!(cfg.profile, BbrProfile::Aggressive);
                assert_eq!(cfg.initial_cwnd_packets, 48);
            }
            other => panic!("expected Bbr(Aggressive, 48), got {other:?}"),
        }
    }

    #[test]
    fn hysteria2_handshake_timeout_respects_inheritance_chain() {
        use super::{DEFAULT_HANDSHAKE_TIMEOUT, resolve_hy2_handshake_timeout_from_parts};
        use std::time::Duration;

        // 1. security.handshakeTimeoutSecs wins over inbound/general policy.
        assert_eq!(
            resolve_hy2_handshake_timeout_from_parts(Some(19), Some(Duration::from_secs(7))),
            Duration::from_secs(19)
        );
        // 2. When security.handshakeTimeoutSecs omitted, inherited inbound/general policy wins.
        assert_eq!(
            resolve_hy2_handshake_timeout_from_parts(None, Some(Duration::from_secs(7))),
            Duration::from_secs(7)
        );
        // 3. When both omitted, falls back to DEFAULT_HANDSHAKE_TIMEOUT.
        assert_eq!(
            resolve_hy2_handshake_timeout_from_parts(None, None),
            DEFAULT_HANDSHAKE_TIMEOUT
        );
    }

    #[test]
    fn hysteria2_multi_key_ech_selects_matching_secondary_key_for_client_hello() {
        use super::{PreparedHysteria2Inbound, select_per_conn_tls_config};
        use crate::hysteria2::quic_ech::{QuicInitialHelloCache, test_support};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use weneed_config_adapter::{
            GeneralQuicLimits, NativeQuicGeneralPlan, parse_native_config_json,
        };
        use weneed_platform_net::NtpClock;

        let (cert_pem, key_pem) = test_self_signed_pem("inner.hy2-ech.test");
        let combined_keys = test_support::build_multi_key_ech_keys_b64(&[
            (0x11, "public1.test"),
            (0x22, "public2.test"),
        ]);

        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy-ech",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14463},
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
                "settings": {"users": [{"name": "u1", "password": "pw"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let prepared = PreparedHysteria2Inbound::prepare(
            &parsed.inbounds()[0],
            &clock,
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
        )
        .unwrap();
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 14463);

        // Encrypt a ClientHelloOuter targeting key 2 (config_id = 0x22, HKDF-SHA256, AES-128-GCM)
        // in a QUIC v1 Initial packet and confirm select_per_conn_tls_config switches off primary!
        let ch_handshake = test_support::build_synthetic_ech_client_hello(0x22, 0x0001, 0x0001);
        let dcid = [0xAAu8; 8];
        let pkt = test_support::encrypt_client_initial(0x0000_0001, &dcid, 0, 0, &ch_handshake);
        let cache = QuicInitialHelloCache::default();
        cache.feed_datagram(peer, &pkt);
        let raw_hello = cache
            .try_take_or_waiter(peer, &dcid)
            .expect("single-packet complete")
            .expect("hello present");

        let cfg_primary =
            select_per_conn_tls_config(&prepared, Some(peer.ip()), Some(local.ip()), None);
        let cfg_key2 = select_per_conn_tls_config(
            &prepared,
            Some(peer.ip()),
            Some(local.ip()),
            Some(&raw_hello),
        );

        let ech_primary = cfg_primary.ech_config.as_ref().expect("primary ECH config");
        let ech_selected = cfg_key2.ech_config.as_ref().expect("selected ECH config");
        assert!(
            !std::sync::Arc::ptr_eq(ech_primary, ech_selected),
            "expected key2 ECH ServerEchConfig to differ from primary key1"
        );
    }

    #[test]
    fn hysteria2_carrier_uncounted_and_substreams_enforce_max_user_connections() {
        use crate::connection_policy::{PolicyEnforcer, PolicyRejectReason};
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;
        use weneed_config_adapter::{NativeAccountControl, parse_native_config_json};
        use weneed_platform_net::NtpClock;
        use weneed_reality_server_flight::CancellationToken;

        let (cert_pem, key_pem) = test_self_signed_pem("hy2-a15.test");
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "maxUserConnections": 2
                }
            },
            "inbound": [{
                "tag": "hy-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14464},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"name": "u1", "password": "pw"}]}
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

        // Outer QUIC carrier is admitted uncounted (does not consume maxUserConnections).
        let carrier = enforcer
            .admit_carrier_session("hy-in", None, Some(("hy2-user", &control)), Some(client_ip))
            .expect("outer QUIC carrier admitted");
        assert_eq!(enforcer.active_counted_connections("hy-in", "hy2-user"), 0);

        let s1 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("1st TCP/UDP substream admitted");
        let s2 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("2nd TCP/UDP substream admitted");
        assert_eq!(enforcer.active_counted_connections("hy-in", "hy2-user"), 2);
        assert_eq!(
            carrier.try_admit_substream(CancellationToken::new()).err(),
            Some(PolicyRejectReason::MaxUserConnectionsExceeded)
        );
        drop(s1);
        assert_eq!(enforcer.active_counted_connections("hy-in", "hy2-user"), 1);
        let _s3 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("3rd substream admitted after 1st closed");
        drop(s2);
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "live loopback test verifies Hysteria 2 server init windows, max_conn budget, and multi-MB transfer"
    )]
    async fn g24_hysteria2_server_advertises_init_windows_and_budgets_max_conn() {
        use super::{
            PreparedHysteria2Inbound, build_server_transport_config, initial_server_strategy,
        };
        use weneed_quic_transport::{QuicMemoryBudget, QuicTransportSpec, QuicWindowDefaults, build_transport_config};
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use std::time::Duration;
        use weneed_config_adapter::{
            GeneralQuicLimits, NativeQuicCongestion, NativeQuicGeneralPlan, NativeQuicWindowPlan,
            parse_native_config_json,
        };
        use weneed_platform_net::NtpClock;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = test_der_to_pem("CERTIFICATE", cert.cert.der().as_ref());
        let key_pem = test_der_to_pem("PRIVATE KEY", &cert.signing_key.serialize_der());
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy2-g24",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14470},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"name": "u1", "password": "pw"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let prepared = PreparedHysteria2Inbound::prepare(
            &parsed.inbounds()[0],
            &clock,
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
        )
        .unwrap();

        let ((srv_transport, srv_cost), _cc) = build_server_transport_config(
            &prepared,
            initial_server_strategy(&prepared.plan),
            0,
        );
        assert_eq!(
            srv_cost,
            QuicMemoryBudget::connection_cost(20_971_520, 10_485_760)
                + if prepared.plan.udp_relay() {
                    2 * 1_048_576
                } else {
                    0
                },
            "Hysteria 2 must reserve the maximum windows and both enabled datagram queues"
        );

        let mut tls_srv = (*prepared.tls.config).clone();
        tls_srv.alpn_protocols = vec![b"h3".to_vec()];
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
            let sid = recv.id();
            assert_eq!(
                conn.stream_receive_window(sid),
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
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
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

    fn build_loopback_h3_endpoints() -> (quinn::Endpoint, quinn::Endpoint, std::net::SocketAddr) {
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::Arc;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate self-signed cert");
        let certs = vec![cert.cert.der().clone()];
        let key = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .expect("parse private key");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_srv = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("server TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert");
        tls_srv.alpn_protocols = vec![b"h3".to_vec()];
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).expect("quic server"),
        ));
        let srv_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind server endpoint");
        let srv_addr = srv_ep.local_addr().expect("server local addr");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).expect("add root cert");
        let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cli.alpn_protocols = vec![b"h3".to_vec()];
        let cli_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_cli).expect("quic client"),
        ));
        let mut cli_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind client endpoint");
        cli_ep.set_default_client_config(cli_cfg);
        (srv_ep, cli_ep, srv_addr)
    }

    #[tokio::test]
    async fn hysteria2_post_auth_uni_loop_preserves_delayed_h3_critical_streams() {
        use super::{CLOSE_ERR_CODE_OK, run_server_uni_loop};
        use std::time::Duration;
        use weneed_reality_server_flight::CancellationToken;

        let (srv_ep, cli_ep, srv_addr) = build_loopback_h3_endpoints();
        let srv_cancel = CancellationToken::new();
        let srv_cancel_c = srv_cancel.clone();
        let srv_task = tokio::spawn(async move {
            let conn = srv_ep
                .accept()
                .await
                .expect("incoming conn")
                .await
                .expect("accept conn");
            let uni_task = tokio::spawn(run_server_uni_loop(conn.clone(), srv_cancel_c));
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept echo bi-stream");
            let mut ping = [0u8; 4];
            recv.read_exact(&mut ping).await.expect("read ping");
            assert_eq!(&ping, b"ping");
            send.write_all(b"pong").await.expect("write pong");
            send.finish().expect("finish pong");
            let _ = conn.closed().await;
            uni_task.await.expect("uni loop exit");
        });

        let cli_conn = cli_ep
            .connect(srv_addr, "localhost")
            .expect("connect quic")
            .await
            .expect("quic handshake");

        let _stalled = cli_conn.open_uni().await.expect("open stalled uni");
        let mut ctrl_a = cli_conn.open_uni().await.expect("open control uni a");
        ctrl_a
            .write_all(&[0x00, 0x04, 0x00])
            .await
            .expect("write control a");
        let mut enc_uni = cli_conn.open_uni().await.expect("open qpack encoder uni");
        enc_uni.write_all(&[0x02]).await.expect("write encoder");
        let mut dec_uni = cli_conn.open_uni().await.expect("open qpack decoder uni");
        dec_uni.write_all(&[0x03]).await.expect("write decoder");
        let mut unknown_uni = cli_conn.open_uni().await.expect("open unknown uni");
        unknown_uni
            .write_all(&[0x21])
            .await
            .expect("write unknown");

        let unknown_stop = tokio::time::timeout(Duration::from_secs(10), unknown_uni.stopped())
            .await
            .expect("unknown uni must be stopped promptly")
            .expect("unknown uni stop result");
        assert_eq!(unknown_stop, Some(quinn::VarInt::from_u32(0)));

        let mut ctrl_b = cli_conn.open_uni().await.expect("open duplicate control");
        ctrl_b.write_all(&[0x00]).await.expect("write control b");
        let (dup_stopped, mut kept_ctrl) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                res = ctrl_a.stopped() => (res.expect("ctrl_a stop"), ctrl_b),
                res = ctrl_b.stopped() => (res.expect("ctrl_b stop"), ctrl_a),
            }
        })
        .await
        .expect("duplicate control uni must be stopped");
        assert_eq!(dup_stopped, Some(quinn::VarInt::from_u32(0)));

        let (mut bi_send, mut bi_recv) = cli_conn.open_bi().await.expect("open bi");
        bi_send.write_all(b"ping").await.expect("write ping");
        bi_send.finish().expect("finish ping");
        let mut pong = [0u8; 4];
        bi_recv.read_exact(&mut pong).await.expect("read pong");
        assert_eq!(&pong, b"pong");

        assert!(cli_conn.close_reason().is_none(), "connection must stay open");
        for (label, stream) in [
            ("control", &mut kept_ctrl),
            ("qpack encoder", &mut enc_uni),
            ("qpack decoder", &mut dec_uni),
        ] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), stream.stopped())
                    .await
                    .is_err(),
                "retained {label} stream must not receive STOP_SENDING"
            );
        }

        srv_cancel.cancel();
        cli_conn.close(CLOSE_ERR_CODE_OK.into(), b"done");
        srv_task.await.expect("server task exit");
        cli_ep.wait_idle().await;
    }
}
