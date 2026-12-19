// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 client outbound runtime.
//!
//! Pools one authenticated QUIC + alive HTTP/3 `/auth` session per endpoint with automatic
//! reconnect, optional Salamander/Gecko UDP obfuscation, source-port/IP hopping, ECH/mTLS/pinning
//! TLS 1.3 `["h3"]` configuration, Brutal/BBR TX negotiation, eager/deferred `fastOpen` TCP `0x401`
//! dialing, and RFC 9221 fragmented UDP relay sessions.
use crate::dial_detour_hooks::PlatformNetworkDetourExt as _;

#[cfg(feature = "udp-relay")]
use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
#[cfg(feature = "udp-relay")]
use std::sync::atomic::{AtomicU16, AtomicU32};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use quinn::AsyncUdpSocket as _;
use rustls::ClientConfig;
use rustls::pki_types::CertificateDer;
#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
use weneed_config_adapter::{
    AddressPlan, DirectDialSources, GeneralQuicLimits, NativeHysteria2OutboundPlan,
    NativeQuicCongestion, NativeQuicGeneralPlan, mbps_to_bps,
};
use weneed_quic_transport::congestion::{
    BbrProfile, CongestionStrategy, ProfiledBbrConfig, SwitchableCongestionFactory,
    SwitchableCongestionHandle,
};
use weneed_h3_transport::{h3, h3_quinn};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination};
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Host, Network};

use super::obfs::ObfsUdpSocket;
use super::protocol::{
    AUTH_RESPONSE_STATUS, CLOSE_ERR_CODE_OK, HEADER_AUTH, HEADER_CC_RX, HEADER_PADDING,
    encode_tcp_request, format_destination, parse_cc_rx_header,
    random_padding_ascii, read_tcp_response,
};
#[cfg(feature = "udp-relay")]
use super::protocol::{
    DEFAULT_MAX_DATAGRAM_FRAME_SIZE, HEADER_UDP, UdpDatagramFrame, UdpDefragmenter,
    encode_fragmented_udp, parse_destination,
};
use weneed_tls_certs::ech_client::PreparedClientEch;
use weneed_tls_certs::live_reload::GenerationClientSessionStore;
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamingRelayReport,
};
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use weneed_platform_net::platform_network::PreparedUdpSocket;
use weneed_quic_transport::{
    HopDialFn, HoppingController, QuicMemoryBudget, QuicTransportSpec,
    QuicWindowDefaults, build_transport_windows, sample_hop_destination,
};
use weneed_tls_certs::raw_tls_config::{cert_not_after_unix_secs, load_client_identity};
use crate::tls_bridge::{
    RemoteTlsClientOptions, build_remote_ech_outer_verifier, build_remote_tls_client_config,
};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpConnection, UdpDispatchError};
use weneed_quic_transport::runtime::{
    STOP_BUDGET, SessionIo, SessionPool, SessionResources, SocketTracker, Tasks as SessionTasks,
};
use crate::QuicTransportSnapshot;
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(feature = "udp-relay")]
type UdpSessionTable = Arc<Mutex<HashMap<u32, mpsc::Sender<(String, Vec<u8>)>>>>;

#[cfg(feature = "udp-relay")]
fn start_packet_receiver(
    conn: &quinn::Connection,
    owner: &SessionTasks,
) -> UdpSessionTable {
    let sessions = UdpSessionTable::default();
    let source = conn.clone();
    let receivers = Arc::clone(&sessions);
    owner.spawn(async move {
        let mut defrag = UdpDefragmenter::default();
        while let Ok(raw) = source.read_datagram().await {
            let Ok(frame) = UdpDatagramFrame::decode(&raw) else { continue };
            let id = frame.session_id;
            let Some((addr, payload)) = defrag.feed(frame) else { continue };
            let sender = receivers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&id)
                .cloned();
            // Do not let a stalled or closed association hold up the shared reader.
            if let Some(sender) = sender {
                match sender.try_send((addr, payload.to_vec())) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
    });
    sessions
}

struct DialedTransport {
    remote: SocketAddr,
    endpoint_socket: Arc<dyn quinn::AsyncUdpSocket>,
    initial_lease: crate::PathLease,
    hopping_guard: Option<Arc<HoppingController>>,
}

struct Hy2EstablishedCandidate {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    initial_lease: crate::PathLease,
    hopping_guard: Option<Arc<HoppingController>>,
    drivers: Arc<SessionTasks>,
    memory_guard: weneed_quic_transport::QuicMemoryGuard,
}

struct Hy2RaceAttemptError {
    failure: VlessRawFailure,
    denial: Option<weneed_platform_net::quic_memory_budget::QuicMemoryDenial>,
}

struct Hy2DirectDialContext<'a> {
    sock_quic: NativeQuicGeneralPlan,
    authority: &'a crate::NetworkAuthority,
    transport: &'a Arc<quinn::TransportConfig>,
    chrome_parrot: bool,
    known_expired: bool,
    cost: u64,
    deadline: Instant,
    hs_timeout: Option<Duration>,
    scope: Option<crate::ResolverScope>,
    driver_tasks: &'a Arc<SessionTasks>,
    resources: &'a Arc<SessionResources>,
}

impl Hy2DirectDialContext<'_> {
    fn attempt_hs_deadline(&self) -> Instant {
        self.hs_timeout
            .map_or(self.deadline, |dur| {
                weneed_stream_transport::deadline::constrain_deadline(self.deadline, Instant::now(), dur)
            })
    }
}

struct Hy2HandshakeCtx<'a> {
    endpoint: &'a quinn::Endpoint,
    remote: SocketAddr,
    sni: &'a str,
    path: &'a crate::PathLease,
    hs_deadline: Instant,
    cancel: &'a CancellationToken,
}

type ActiveFlow = weneed_quic_transport::runtime::StreamLease<PooledSession>;

struct PooledSession {
    conn: quinn::Connection,
    released: CancellationToken,
    _h3_send_hold: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    #[cfg(feature = "udp-relay")]
    server_udp_enabled: bool,
    #[cfg(feature = "udp-relay")]
    udp_sessions: UdpSessionTable,
    #[cfg(feature = "udp-relay")]
    next_session_id: AtomicU32,
    #[cfg(feature = "udp-relay")]
    next_packet_id: AtomicU16,
    tls_auth_gen: Option<(Arc<AtomicU64>, u64)>,
    cert_not_after_unix_secs: AtomicI64,
    retired: AtomicBool,
}

impl PooledSession {
    fn auth_gen_stale(&self) -> bool {
        is_auth_gen_stale(self.tls_auth_gen.as_ref())
    }

    fn cert_expired(&self, now_secs: i64) -> bool {
        is_cert_not_after_expired(self.cert_not_after_unix_secs.load(Ordering::Acquire), now_secs)
    }

    fn is_healthy(&self, now_secs: i64) -> bool {
        !self.retired.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
            && !self.auth_gen_stale()
            && !self.cert_expired(now_secs)
    }

}

impl Drop for PooledSession {
    fn drop(&mut self) {
        self.released.cancel();
    }
}

struct EndpointInner {
    plan: NativeHysteria2OutboundPlan,
    platform: PlatformNetwork,
    counters: Arc<RawCounters>,
    resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
    selector: Arc<dyn AddressSelector>,
    server_resolver: Option<crate::server_resolution::ServerEndpointResolver>,
    ip_strategy: Option<weneed_config_adapter::NativeDnsIpStrategy>,
    dial_sources: DirectDialSources,
    base_tls_config: Arc<ClientConfig>,
    ech: Option<PreparedClientEch>,
    general_quic: NativeQuicGeneralPlan,
    memory_budget: Arc<QuicMemoryBudget>,
    quic_limits: GeneralQuicLimits,
    tls_auth_gen: Option<Arc<AtomicU64>>,
    local_resumption: Option<Arc<GenerationClientSessionStore>>,
    client_cert_resolver: Option<Arc<weneed_tls_certs::live_reload::LiveClientCertResolver>>,
    static_client_cert_not_after: Option<i64>,
    peer_expiry_policy: weneed_tls_certs::raw_tls_config::PeerCertExpiryPolicy,
    earliest_peer_not_after: Arc<AtomicI64>,
    ntp_clock: Mutex<Option<Arc<NtpClock>>>,
    dispatcher: OnceLock<Weak<dyn crate::native_socks_transport::NativeTcpDispatcher<Session = crate::socks_raw_async_session::RawUploadReady>>>,
    pool: Arc<SessionPool<PooledSession>>,
}

/// Prepared `protocol: "hysteria2"` outbound dispatcher endpoint.
#[derive(Clone)]
pub struct Hysteria2OutboundEndpoint {
    inner: Arc<EndpointInner>,
}

impl Hysteria2OutboundEndpoint {
    /// Prepares the endpoint with the caller's dial plan and QUIC resource limits.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS or ECH client configuration fails.
    #[allow(
        clippy::too_many_lines,
        reason = "Prepare TLS, ECH, per-generation resource limits, and live client certificate updates together"
    )]
    pub fn prepare(
        plan: &NativeHysteria2OutboundPlan,
        context: crate::quic_endpoint::QuicEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let crate::quic_endpoint::QuicEndpointPrepareContext {
            dial_options,
            platform,
            counters,
            resolution_backend,
            selector,
            general_quic,
            quic_limits,
        } = context;
        let base_tls_config = build_remote_tls_client_config(
            Some(plan.tls()),
            &RemoteTlsClientOptions {
                is_initial_origin: true,
                force_tls13: true,
                default_alpn: vec![b"h3".to_vec()],
                disable_sni: plan.disable_sni(),
                apply_http1_browser_profile: false,
            },
        )
        .map_err(|_| VlessRawPrepareError::Unsupported("Hysteria 2 client TLS config failed"))?;

        let ech = if let Some(ech_plan) = plan.tls().ech.as_ref() {
            let outer_verifier = build_remote_ech_outer_verifier(Some(plan.tls()))
                .map_err(|_| VlessRawPrepareError::Unsupported("Hysteria 2 ECH verifier failed"))?;
            Some(
                PreparedClientEch::prepare_remote(ech_plan, outer_verifier, plan.tls().insecure)
                    .with_quic(true),
            )
        } else {
            None
        };

        let registry = weneed_tls_certs::live_reload::current_registry();
        let tls_auth_gen = registry.as_ref().map(|reg| reg.tls_auth_gen_handle());
        let ntp_clock = registry.as_ref().map(|reg| reg.ntp_clock());
        let chrome_parrot =
            plan.tls().fingerprint == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        let local_resumption = if registry.is_none() && plan.session_tickets() && !chrome_parrot {
            Some(Arc::new(GenerationClientSessionStore::new(
                Arc::new(AtomicU64::new(0)),
                None,
            )))
        } else {
            None
        };
        let (client_cert_resolver, static_client_cert_not_after) =
            if let Some(mat) = plan.tls().client_cert.as_ref() {
                if mat.auto_reload()
                    && let Some(reg) = registry.as_ref()
                {
                    let resolver = reg
                        .client_cert_resolver(mat, base_tls_config.crypto_provider())
                        .ok();
                    let fallback = if resolver.is_none() {
                        load_client_identity(mat).ok().and_then(|(chain, _)| {
                            chain
                                .iter()
                                .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                                .min()
                        })
                    } else {
                        None
                    };
                    (resolver, fallback)
                } else {
                    let static_na = load_client_identity(mat).ok().and_then(|(chain, _)| {
                        chain
                            .iter()
                            .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                            .min()
                    });
                    (None, static_na)
                }
            } else {
                (None, None)
            };

        let dial_sources = plan.dial_sources();
        let pass_domain_to_detour = dial_options
            .is_some_and(|opts| opts.detour.is_some() && !opts.has_explicit_domain_resolver);
        let ip_strategy = dial_options.and_then(|opts| opts.ip_strategy);
        let server_resolver = plan.endpoint().map(|ep| {
            crate::server_resolution::ServerEndpointResolver::new(
                ep.address.clone(),
                ep.port,
                plan.discovery().cloned(),
                plan.domain_resolver(),
                pass_domain_to_detour,
                true,
                ip_strategy,
                resolution_backend.clone(),
                Arc::clone(&selector),
                platform.network_authority().clone(),
            )
        });

        Ok(Self {
            inner: Arc::new(EndpointInner {
                plan: plan.clone(),
                platform,
                counters,
                resolution_backend,
                selector,
                server_resolver,
                ip_strategy,
                dial_sources,
                base_tls_config,
                ech,
                general_quic,
                memory_budget: weneed_platform_net::connection_budget::current_resource_budgets().map_or_else(
                    || QuicMemoryBudget::new(quic_limits.max_memory_bytes),
                    |budgets| Arc::clone(&budgets.quic_memory),
                ),
                quic_limits,
                tls_auth_gen,
                local_resumption,
                client_cert_resolver,
                static_client_cert_not_after,
                peer_expiry_policy:
                    weneed_tls_certs::raw_tls_config::PeerCertExpiryPolicy::from_remote_tls_plan(
                        Some(plan.tls()),
                    ),
                earliest_peer_not_after: Arc::new(AtomicI64::new(i64::MAX)),
                ntp_clock: Mutex::new(ntp_clock),
                dispatcher: OnceLock::new(),
                pool: SessionPool::new(),
            }),
        })
    }

    #[must_use]
    pub fn supports_tcp(&self) -> bool {
        self.inner.plan.tcp_relay()
    }

    /// Bind this session pool to the single generation that prepares it.
    ///
    /// # Errors
    /// Rejects a second owner or an endpoint already stopping.
    pub fn register_pool(
        &self,
        owners: &mut weneed_quic_transport::runtime::SessionOwners,
    ) -> Result<(), VlessRawPrepareError> {
        owners.register(&self.inner.pool).map_err(|_| {
            VlessRawPrepareError::Configuration("QUIC session pool already owned or stopped")
        })
    }

    pub fn install_dispatcher(
        &self,
        dispatcher: &Weak<dyn crate::native_socks_transport::NativeTcpDispatcher<Session = crate::socks_raw_async_session::RawUploadReady>>,
    ) {
        self.inner.dispatcher.get_or_init(|| dispatcher.clone());
    }

    #[must_use]
    pub fn supports_udp(&self) -> bool {
        self.inner.plan.udp_relay()
    }

    pub fn set_ntp_clock(&self, clock: Option<Arc<NtpClock>>) {
        *self
            .inner
            .ntp_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = clock;
    }

    fn current_client_cert_not_after(&self) -> Option<i64> {
        if let Some(resolver) = self.inner.client_cert_resolver.as_ref() {
            use rustls::client::ResolvesClientCert as _;
            return resolver.resolve(&[], &[]).and_then(|ck| {
                ck.cert
                    .iter()
                    .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                    .min()
            });
        }
        self.inner.static_client_cert_not_after
    }

    fn now_unix_secs(&self) -> i64 {
        let clock = self
            .inner
            .ntp_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(clock) = clock {
            clock.now_unix_ms().div_euclid(1000)
        } else {
            system_now_unix_ms().div_euclid(1000)
        }
    }

    pub async fn shutdown(&self) {
        self.inner.pool.shutdown(Instant::now() + STOP_BUDGET).await;
    }

    #[must_use]
    pub fn transport_snapshot(&self) -> QuicTransportSnapshot {
        self.inner.pool.snapshot()
    }

    async fn get_or_connect(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Arc<PooledSession>, VlessRawFailure> {
        let ep = self.clone();
        let dial_cancel = cancel.clone();
        self.inner
            .pool
            .acquire(
                deadline,
                cancel,
                |sessions| {
                    let now = self.now_unix_secs();
                    sessions.retain(|s| s.is_healthy(now));
                    sessions.first().cloned()
                },
                move |drivers, resources| async move {
                    ep.establish_session(deadline, &dial_cancel, scope, drivers, resources)
                        .await
                },
            )
            .await
    }

    fn build_quinn_client_cfg(
        &self,
        tls_base: &Arc<ClientConfig>,
        transport: Arc<quinn::TransportConfig>,
        known_expired: bool,
    ) -> Result<quinn::ClientConfig, VlessRawFailure> {
        let mut tls_mut = (**tls_base).clone();
        let chrome_parrot = self.inner.plan.tls().fingerprint
            == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        tls_mut.enable_early_data = false;
        if chrome_parrot || !self.inner.plan.session_tickets() || known_expired {
            tls_mut.resumption = rustls::client::Resumption::disabled();
            if known_expired {
                self.inner
                    .earliest_peer_not_after
                    .store(i64::MAX, Ordering::Release);
            }
        } else if let Some(ref local_store) = self.inner.local_resumption {
            tls_mut.resumption = Arc::clone(local_store).into_resumption();
        }
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_mut)
            .map_err(|_| failure(Phase::Connect, Kind::Tls))?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        cfg.transport_config(transport);
        Ok(cfg)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Establishes QUIC transport, optional Realm punch or hopping socket, ECH retry, H3 auth, and UDP demux task"
    )]
    async fn establish_session(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
        driver_tasks: Arc<SessionTasks>,
        resources: Arc<SessionResources>,
    ) -> Result<(Arc<PooledSession>, SessionIo), VlessRawFailure> {
        if self.inner.pool.stop_signal().is_cancelled() || cancel.is_cancelled() {
            return Err(failure(Phase::Connect, Kind::Cancelled));
        }

        let initial_strategy = initial_client_strategy(&self.inner.plan);
        let q = self.inner.plan.quic();
        let (factory, cc_handle) = SwitchableCongestionFactory::new(initial_strategy);
        let (mut transport, windows) = build_transport_windows(&QuicTransportSpec {
            congestion: &self.inner.plan.congestion(),
            windows: q.windows,
            max_idle_timeout: Duration::from_secs(u64::from(q.max_idle_timeout_secs.get())),
            keep_alive_interval: (q.keep_alive_secs > 0)
                .then(|| Duration::from_secs(u64::from(q.keep_alive_secs))),
            initial_packet_size_bytes: q.initial_packet_size_bytes,
            disable_path_mtu_discovery: q.disable_path_mtu_discovery,
            node_gso: q.gso,
            general_quic: self.inner.general_quic,
            limits: self.inner.quic_limits,
            window_defaults: QuicWindowDefaults::client(),
            default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
            max_concurrent_bidi_streams: Some(q.max_incoming_streams),
            max_concurrent_uni_streams: Some(64),
            congestion_override: Some(factory),
        });
        // Match Quinn's transport-or-crypto decision before reserving and resolving ECH.
        let chrome_parrot = self.inner.plan.tls().fingerprint
            == Some(weneed_config_adapter::BrowserFingerprint::Chrome133)
            || self.inner.base_tls_config.client_hello_profile()
                == Some(rustls::client::ClientHelloProfile::Chrome133);
        transport.chrome_parrot(chrome_parrot);
        let cost = weneed_quic_transport::runtime::configure_datagram_budget(
            &mut transport, windows, self.inner.plan.datagram_queues(),
        );
        let transport = Arc::new(transport);
        let auth_gen_snapshot = self
            .inner
            .tls_auth_gen
            .as_ref()
            .map(|h| (Arc::clone(h), h.load(Ordering::Acquire)));

        let now_secs = self.now_unix_secs();
        let peer_not_after_cached = self.inner.earliest_peer_not_after.load(Ordering::Acquire);
        let client_not_after = self.current_client_cert_not_after().unwrap_or(i64::MAX);
        let known_expired = peer_not_after_cached != i64::MAX && now_secs >= peer_not_after_cached
            || (client_not_after != i64::MAX && now_secs >= client_not_after);

        let has_obfs = !matches!(
            self.inner.plan.obfs(),
            weneed_config_adapter::Hysteria2Obfs::None
        );
        let has_realm = self.inner.plan.realm().is_some();
        let sock_quic = NativeQuicGeneralPlan {
            gso: !has_obfs && !has_realm && self.inner.general_quic.gso && q.gso,
            ecn: self.inner.general_quic.ecn,
        };
        let authority = self.inner.platform.network_authority().clone();
        let hs_timeout = self
            .inner
            .plan
            .handshake_timeout_secs()
            .map(Duration::from_secs)
            .or_else(|| self.inner.platform.handshake_timeout());

        let (endpoint, conn, initial_lease, winning_drivers) = if let Some(realm_plan) =
            self.inner.plan.realm()
        {
            // Keep NAT hole-punching (`realm`) single-path semantics untouched.
            resources
                .reserve_window(
                    &self.inner.memory_budget,
                    cost,
                    "hysteria2",
                    self.inner.platform.outbound_tag(),
                )
                .await?;
            let socket_tracker = driver_tasks.socket_tracker();
            let stun_targets = crate::hysteria_realm::resolve_stun_targets(
                realm_plan.stun_servers(),
                realm_plan.ip_mode(),
                self.inner.resolution_backend.as_ref(),
                &self.inner.selector,
                realm_plan.domain_resolver(),
                deadline,
                cancel,
            )
            .await;
            let primary_stun = stun_targets
                .first()
                .copied()
                .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;

            let mut prepared_sock =
                self.prepare_udp_socket(primary_stun, deadline, cancel, scope)?;
            prepared_sock
                .emit_initial_udp_noise()
                .await
                .map_err(platform_error)?;
            let (wrapped_sock, initial_lease) =
                crate::quic_socket::wrap_session_udp_socket(
                    prepared_sock,
                    authority,
                    sock_quic,
                    &socket_tracker,
                )
                .map_err(platform_error)?;
            let demux = crate::hysteria_realm::RealmDemuxUdpSocket::wrap(wrapped_sock);
            let local_addr = demux.local_addr().unwrap_or(primary_stun);
            let port_map = crate::hysteria_realm::PortMappingGuard::start(
                realm_plan.port_mapping(),
                local_addr,
                self.inner.platform.clone(),
                cancel.clone(),
            )
            .await;

            let stun_timeout = Duration::from_secs(realm_plan.stun_timeout_secs());
            let mut my_addrs = crate::hysteria_realm::discover_stun_addresses(
                &demux,
                &stun_targets,
                realm_plan.ip_mode(),
                stun_timeout,
                true,
                cancel,
            )
            .await;
            if let Some(ext) = port_map.mapped_addr()
                && ext.port() != 0
                && crate::hysteria_realm::stun::ip_mode_matches_ip(realm_plan.ip_mode(), ext.ip())
                && !my_addrs.contains(&ext)
            {
                my_addrs.push(ext);
            }
            if my_addrs.is_empty() && local_addr.port() != 0 {
                if !local_addr.ip().is_unspecified()
                    && crate::hysteria_realm::stun::ip_mode_matches_ip(
                        realm_plan.ip_mode(),
                        local_addr.ip(),
                    )
                {
                    my_addrs.push(local_addr);
                } else if primary_stun.ip().is_loopback() {
                    my_addrs.push(SocketAddr::new(primary_stun.ip(), local_addr.port()));
                }
            }
            if my_addrs.is_empty() {
                port_map.shutdown().await;
                return Err(failure(Phase::Connect, Kind::Internal));
            }
            let my_addr_strs: Vec<String> =
                my_addrs.iter().take(8).map(ToString::to_string).collect();

            let mut nonce_bytes = [0u8; 16];
            let mut obfs_bytes = [0u8; 32];
            crate::hysteria_realm::fill_random_bytes(&mut nonce_bytes);
            crate::hysteria_realm::fill_random_bytes(&mut obfs_bytes);
            let nonce_hex = crate::hysteria_realm::encode_hex_lower(&nonce_bytes);
            let obfs_hex = crate::hysteria_realm::encode_hex_lower(&obfs_bytes);

            let punch_timeout = Duration::from_secs(realm_plan.punch_timeout_secs());
            // CRITICAL ORDER: register punch (nonce, obfs) BEFORE calling POST /v1/{id}/connect
            let mut punch_reg = demux.register_punch(
                nonce_bytes,
                obfs_bytes,
                punch_timeout + Duration::from_secs(5),
            );

            let http_client = crate::hysteria_realm::RealmHttpClient::new(
                realm_plan.clone(),
                self.inner.platform.clone(),
                self.inner.resolution_backend.clone(),
                Arc::clone(&self.inner.selector),
                self.inner.dispatcher.get().and_then(Weak::upgrade),
            )
            .map_err(|_| failure(Phase::Connect, Kind::Tls))?;

            let connect_resp = http_client
                .connect_rendezvous(
                    realm_plan.realm_id(),
                    &crate::hysteria_realm::RealmPunchPayload {
                        addresses: my_addr_strs,
                        nonce: nonce_hex,
                        obfs: obfs_hex,
                    },
                    cancel,
                )
                .await
                .map_err(|e| VlessRawFailure::io(Phase::Connect, &e));
            let connect_resp = match connect_resp {
                Ok(r) => r,
                Err(err) => {
                    port_map.shutdown().await;
                    return Err(err);
                }
            };
            let peer_addrs: Vec<SocketAddr> = connect_resp
                .addresses
                .iter()
                .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
                .collect();
            let cands = crate::hysteria_realm::candidate_punch_addrs(
                &my_addrs,
                &peer_addrs,
                realm_plan.ip_mode(),
            );
            let winning_peer = crate::hysteria_realm::run_punch_exchange_pre_quic(
                &demux,
                &mut punch_reg,
                &cands,
                &nonce_bytes,
                &obfs_bytes,
                punch_timeout,
                cancel,
            )
            .await;
            punch_reg.keep_grace_window(Duration::from_secs(10));
            port_map.shutdown().await;
            let Some(winning_peer) = winning_peer else {
                return Err(failure(Phase::Connect, Kind::Deadline));
            };

            let demux_dyn: Arc<dyn quinn::AsyncUdpSocket> =
                Arc::clone(&demux) as Arc<dyn quinn::AsyncUdpSocket>;
            let obfs_sock = ObfsUdpSocket::wrap_if_configured(demux_dyn, self.inner.plan.obfs())
                .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            let endpoint_config = if chrome_parrot {
                quinn::EndpointConfig::chrome_parrot()
            } else {
                quinn::EndpointConfig::default()
            };
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                endpoint_config,
                None,
                obfs_sock,
                driver_tasks.clone(),
            )
            .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            let realm_hs_deadline = hs_timeout.map_or(deadline, |dur| {
                weneed_stream_transport::deadline::constrain_deadline(deadline, Instant::now(), dur)
            });
            let conn = self
                .handshake_candidate_quic(
                    &endpoint,
                    winning_peer,
                    &initial_lease,
                    &transport,
                    known_expired,
                    realm_hs_deadline,
                    cancel,
                )
                .await?;
            (endpoint, conn, initial_lease, None)
        } else {
            let direct_ctx = Hy2DirectDialContext {
                sock_quic,
                authority: &authority,
                transport: &transport,
                chrome_parrot,
                known_expired,
                cost,
                deadline,
                hs_timeout,
                scope,
                driver_tasks: &driver_tasks,
                resources: &resources,
            };
            self.establish_direct_quic(&direct_ctx, cancel).await?
        };
        let hs_deadline = hs_timeout.map_or(deadline, |dur| {
            weneed_stream_transport::deadline::constrain_deadline(deadline, Instant::now(), dur)
        });

        let live_client_not_after = self.current_client_cert_not_after();
        let cert_not_after = AtomicI64::new(live_client_not_after.unwrap_or(i64::MAX));
        let peer_certs = conn
            .peer_identity()
            .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok());
        let peer_slice = peer_certs.as_deref().map(Vec::as_slice);
        let server_min = self
            .inner
            .peer_expiry_policy
            .enforces_peer_expiry(peer_slice)
            .then(|| {
                peer_slice.and_then(
                    weneed_tls_certs::raw_tls_config::min_cert_chain_not_after_unix_secs,
                )
            })
            .flatten();
        if let Some(s_min) = server_min {
            self.inner
                .earliest_peer_not_after
                .store(s_min, Ordering::Release);
        }
        let combined_not_after = match (server_min, live_client_not_after) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(val) = combined_not_after {
            cert_not_after.store(val, Ordering::Release);
        }

        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|_| failure(Phase::Authentication, Kind::Tls))?;

        let aux_tasks = resources.auxiliary();
        aux_tasks.spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let client_rx_bytes = mbps_to_bps(self.inner.plan.down_mbps());
        let auth_req = Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header(HEADER_AUTH, self.inner.plan.password())
            .header(HEADER_CC_RX, client_rx_bytes.to_string())
            .header(HEADER_PADDING, random_padding_ascii(64, 256))
            .body(())
            .map_err(|_| failure(Phase::Authentication, Kind::Internal))?;

        let mut req_stream = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(failure(Phase::Authentication, Kind::Cancelled)),
            () = initial_lease.cancelled() => return Err(failure(Phase::Authentication, Kind::Cancelled)),
            res = tokio::time::timeout_at(hs_deadline.into(), send_request.send_request(auth_req)) => match res {
                Ok(Ok(s)) => s,
                _ => return Err(failure(Phase::Authentication, Kind::Internal)),
            },
        };
        if req_stream.finish().await.is_err() {
            return Err(failure(Phase::Authentication, Kind::Internal));
        }
        let auth_resp = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(failure(Phase::Authentication, Kind::Cancelled)),
            () = initial_lease.cancelled() => return Err(failure(Phase::Authentication, Kind::Cancelled)),
            res = tokio::time::timeout_at(hs_deadline.into(), req_stream.recv_response()) => match res {
                Ok(Ok(r)) => r,
                _ => return Err(failure(Phase::Authentication, Kind::Internal)),
            },
        };
        if auth_resp.status().as_u16() != AUTH_RESPONSE_STATUS {
            conn.close(CLOSE_ERR_CODE_OK.into(), b"auth failed");
            return Err(failure(Phase::Authentication, Kind::Authentication));
        }

        #[cfg(feature = "udp-relay")]
        let server_udp_enabled = auth_resp
            .headers()
            .get(HEADER_UDP)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let server_rx_hdr = auth_resp
            .headers()
            .get(HEADER_CC_RX)
            .and_then(|v| v.to_str().ok());
        negotiate_client_cc(&self.inner.plan, server_rx_hdr, &cc_handle);

        #[cfg(feature = "udp-relay")]
        let udp_sessions = if server_udp_enabled && self.supports_udp() {
            start_packet_receiver(&conn, aux_tasks)
        } else {
            UdpSessionTable::default()
        };

        let released = CancellationToken::new();
        if let Some(ref drivers) = winning_drivers {
            resources.unregister_race_drivers(drivers);
        }
        let io = SessionIo {
            endpoint,
            conn: conn.clone(),
            code: CLOSE_ERR_CODE_OK,
            released: released.clone(),
            lease: initial_lease,
            resources,
            drivers: winning_drivers,
        };
        let session = Arc::new(PooledSession {
            conn,
            released,
            _h3_send_hold: send_request,
            #[cfg(feature = "udp-relay")]
            server_udp_enabled,
            #[cfg(feature = "udp-relay")]
            udp_sessions,
            #[cfg(feature = "udp-relay")]
            next_session_id: AtomicU32::new(1),
            #[cfg(feature = "udp-relay")]
            next_packet_id: AtomicU16::new(1),
            tls_auth_gen: auth_gen_snapshot,
            cert_not_after_unix_secs: cert_not_after,
            retired: AtomicBool::new(false),
        });
        Ok((session, io))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "candidate socket setup requires peer, detour domain, quic options, authority, deadlines, cancellation, scope, and driver tracker"
    )]
    async fn dial_direct_candidate_socket(
        &self,
        seed_remote: SocketAddr,
        detour_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        authority: &crate::NetworkAuthority,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
        driver_tasks: &Arc<SessionTasks>,
    ) -> Result<DialedTransport, VlessRawFailure> {
        let socket_tracker = driver_tasks.socket_tracker();
        let initial_remote = match self.inner.plan.hopping() {
            Some(hopping) => sample_hop_destination(seed_remote, hopping).unwrap_or(seed_remote),
            None => seed_remote,
        };
        let (wrapped_sock, initial_lease) = if let Some(detour) = self.inner.platform.detour_dialer() {
            #[cfg(not(feature = "udp-relay"))]
            {
                let _ = detour;
                return Err(failure(Phase::Connect, Kind::Internal));
            }
            #[cfg(feature = "udp-relay")]
            {
                let (detour_sock, lease) = if let Some(domain) = detour_domain {
                    let target = weneed_routing_core::Destination::new(
                        weneed_routing_core::Network::Udp,
                        weneed_routing_core::Host::Domain(domain.clone()),
                        initial_remote.port(),
                    );
                    detour
                        .open_quinn_udp_destination(
                            target,
                            initial_remote,
                            deadline,
                            cancel,
                            authority.clone(),
                        )
                        .await
                        .map_err(platform_error)?
                } else {
                    detour
                        .open_quinn_udp_socket(initial_remote, deadline, cancel, authority.clone())
                        .await
                        .map_err(platform_error)?
                };
                (socket_tracker.track_udp_socket(detour_sock), lease)
            }
        } else {
            let mut prepared_sock =
                self.prepare_udp_socket(initial_remote, deadline, cancel, scope)?;
            tokio::select! {
                biased;
                () = self.inner.pool.stop_signal().cancelled() => {
                    return Err(failure(Phase::Connect, Kind::Cancelled));
                }
                () = cancel.cancelled() => {
                    return Err(failure(Phase::Connect, Kind::Cancelled));
                }
                res = prepared_sock.emit_initial_udp_noise() => {
                    res.map_err(platform_error)?;
                }
            }
            crate::quic_socket::wrap_session_udp_socket(
                prepared_sock,
                authority.clone(),
                sock_quic,
                &socket_tracker,
            )
            .map_err(platform_error)?
        };
        let obfs_abstract = ObfsUdpSocket::wrap_if_configured(wrapped_sock, self.inner.plan.obfs())
            .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;

        let (endpoint_socket, hopping_guard) = self.wrap_hopping_socket(
            initial_remote,
            obfs_abstract,
            detour_domain,
            sock_quic,
            authority,
            socket_tracker,
        );
        Ok(DialedTransport {
            remote: initial_remote,
            endpoint_socket,
            initial_lease,
            hopping_guard,
        })
    }

    fn wrap_hopping_socket(
        &self,
        initial_remote: SocketAddr,
        obfs_abstract: Arc<dyn quinn::AsyncUdpSocket>,
        detour_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        authority: &crate::NetworkAuthority,
        socket_tracker: SocketTracker,
    ) -> (
        Arc<dyn quinn::AsyncUdpSocket>,
        Option<Arc<HoppingController>>,
    ) {
        let Some(hopping) = self.inner.plan.hopping() else {
            return (obfs_abstract, None);
        };
        let inner_c = Arc::downgrade(&self.inner);
        let hop_detour_domain = detour_domain.cloned();
        let authority_c = authority.clone();
        let dialer: HopDialFn = Arc::new(move |next_dest| {
            let inner_d = inner_c.clone();
            let auth_d = authority_c.clone();
            let hop_domain = hop_detour_domain.clone();
            let hop_tracker = socket_tracker.clone();
            Box::pin(async move {
                let inner = inner_d.upgrade().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Interrupted, "QUIC endpoint stopped")
                })?;
                let ep = Hysteria2OutboundEndpoint { inner };
                ep.dial_hop_udp_socket(
                    next_dest,
                    hop_domain.as_ref(),
                    sock_quic,
                    auth_d,
                    &hop_tracker,
                )
                .await
            })
        });
        let (sock_dyn, hopper) = HoppingController::bind_initial(
            initial_remote,
            initial_remote,
            obfs_abstract,
            hopping.clone(),
            dialer,
        );
        (sock_dyn, Some(hopper))
    }

    async fn dial_hop_udp_socket(
        &self,
        next_dest: SocketAddr,
        #[cfg_attr(
            not(feature = "udp-relay"),
            allow(
                unused_variables,
                reason = "detour domain is only forwarded when UDP detour dialing is enabled"
            )
        )]
        hop_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        auth_d: crate::NetworkAuthority,
        hop_tracker: &SocketTracker,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let hop_deadline = Instant::now()
            + self
                .inner
                .platform
                .connect_timeout()
                .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT);
        let cancel_token = self.inner.pool.stop_signal().clone();
        let (wrapped, _hop_lease) = if let Some(detour) = self.inner.platform.detour_dialer() {
            #[cfg(not(feature = "udp-relay"))]
            {
                let _ = detour;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "UDP detour unavailable",
                ));
            }
            #[cfg(feature = "udp-relay")]
            {
                let (detour_sock, hop_lease) = if let Some(domain) = hop_domain {
                    let target = weneed_routing_core::Destination::new(
                        weneed_routing_core::Network::Udp,
                        weneed_routing_core::Host::Domain(domain.clone()),
                        next_dest.port(),
                    );
                    detour
                        .open_quinn_udp_destination(
                            target,
                            next_dest,
                            hop_deadline,
                            &cancel_token,
                            auth_d,
                        )
                        .await
                } else {
                    detour
                        .open_quinn_udp_socket(next_dest, hop_deadline, &cancel_token, auth_d)
                        .await
                }
                .map_err(|_| io::Error::other("hopping detour UDP prepare failed"))?;
                (hop_tracker.track_udp_socket(detour_sock), hop_lease)
            }
        } else {
            let mut prep = self
                .prepare_udp_socket(next_dest, hop_deadline, &cancel_token, None)
                .map_err(|_| io::Error::other("hopping UDP prepare failed"))?;
            prep.emit_initial_udp_noise()
                .await
                .map_err(|_| io::Error::other("hopping UDP noise emit failed"))?;
            crate::quic_socket::wrap_session_udp_socket(
                prep,
                auth_d,
                sock_quic,
                hop_tracker,
            )
            .map_err(|_| io::Error::other("hopping UDP lease registration failed"))?
        };
        ObfsUdpSocket::wrap_if_configured(wrapped, self.inner.plan.obfs())
    }

    async fn connect_quic_once(
        &self,
        ctx: &Hy2HandshakeCtx<'_>,
        cfg: quinn::ClientConfig,
    ) -> Result<quinn::Connection, VlessRawFailure> {
        let connecting = ctx
            .endpoint
            .connect_with(cfg, ctx.remote, ctx.sni)
            .map_err(|_| failure(Phase::Connect, Kind::Tls))?;
        tokio::select! {
            biased;
            () = self.inner.pool.stop_signal().cancelled() => Err(failure(Phase::Connect, Kind::Cancelled)),
            () = ctx.cancel.cancelled() => Err(failure(Phase::Connect, Kind::Cancelled)),
            () = ctx.path.cancelled() => Err(failure(Phase::Connect, Kind::Cancelled)),
            res = tokio::time::timeout_at(ctx.hs_deadline.into(), connecting) => match res {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(conn_err)) => {
                    let io_err: io::Error = conn_err.into();
                    if crate::dial_failover::is_local_unreachable_io_error(&io_err) {
                        Err(VlessRawFailure::io(Phase::Connect, &io_err))
                    } else {
                        Err(failure(Phase::Connect, Kind::Tls))
                    }
                }
                Err(_) => Err(failure(Phase::Connect, Kind::Deadline)),
            },
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "QUIC handshake coordinates endpoint, peer, lease, transport, expiry flag, deadline, and cancellation"
    )]
    async fn handshake_candidate_quic(
        &self,
        endpoint: &quinn::Endpoint,
        remote: SocketAddr,
        initial_lease: &crate::PathLease,
        transport: &Arc<quinn::TransportConfig>,
        known_expired: bool,
        hs_deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<quinn::Connection, VlessRawFailure> {
        let ech_attempt = match &self.inner.ech {
            Some(ech) => Some(tokio::select! {
                biased;
                () = self.inner.pool.stop_signal().cancelled() => {
                    return Err(failure(Phase::Connect, Kind::Cancelled));
                }
                () = cancel.cancelled() => {
                    return Err(failure(Phase::Connect, Kind::Cancelled));
                }
                resolved = ech.resolve_async(&self.inner.base_tls_config, hs_deadline) => {
                    resolved.map_err(|_| failure(Phase::Connect, Kind::Tls))?
                }
            }),
            None => None,
        };
        let effective_tls = ech_attempt
            .as_ref()
            .map_or_else(|| Arc::clone(&self.inner.base_tls_config), |a| Arc::clone(&a.config));
        let client_cfg =
            self.build_quinn_client_cfg(&effective_tls, Arc::clone(transport), known_expired)?;
        let sni = self.select_sni_host(&remote);
        let ctx = Hy2HandshakeCtx {
            endpoint,
            remote,
            sni: &sni,
            path: initial_lease,
            hs_deadline,
            cancel,
        };

        match self.connect_quic_once(&ctx, client_cfg).await {
            Ok(conn) => {
                if let Some(ref attempt1) = ech_attempt {
                    attempt1.mark_authenticated();
                }
                Ok(conn)
            }
            Err(err) => {
                if !self.inner.pool.stop_signal().is_cancelled()
                    && !cancel.is_cancelled()
                    && Instant::now() < hs_deadline
                    && let (Some(ech_ref), Some(attempt1)) =
                        (&self.inner.ech, ech_attempt.as_ref())
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let Ok(attempt2) = ech_ref.build_retry_attempt(
                        &self.inner.base_tls_config,
                        &retry_bytes,
                        hs_deadline,
                    ) else {
                        attempt1.mark_failed();
                        return Err(failure(Phase::Connect, Kind::Tls));
                    };
                    let cfg2 = match self.build_quinn_client_cfg(
                        &attempt2.config,
                        Arc::clone(transport),
                        known_expired,
                    ) {
                        Ok(cfg) => cfg,
                        Err(e2) => {
                            attempt2.mark_failed();
                            return Err(e2);
                        }
                    };
                    match self.connect_quic_once(&ctx, cfg2).await {
                        Ok(conn) => {
                            attempt2.mark_authenticated();
                            Ok(conn)
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            Err(err2)
                        }
                    }
                } else {
                    if let Some(ref attempt1) = ech_attempt {
                        attempt1.mark_failed();
                    }
                    Err(err)
                }
            }
        }
    }

    async fn cleanup_hy2_candidate(
        resources: &SessionResources,
        conn: Option<quinn::Connection>,
        endpoint: Option<quinn::Endpoint>,
        hopping_guard: Option<Arc<HoppingController>>,
        drivers: &Arc<SessionTasks>,
        memory_guard: weneed_quic_transport::QuicMemoryGuard,
    ) {
        if let Some(hopper) = hopping_guard {
            hopper.mark_closed();
            resources.unregister_race_hopper(&hopper);
        }
        if let Some(conn) = conn {
            conn.close(CLOSE_ERR_CODE_OK.into(), b"");
            drop(conn);
        }
        if let Some(endpoint) = endpoint {
            endpoint.close(CLOSE_ERR_CODE_OK.into(), b"");
            drop(endpoint);
        }
        resources.finish_race_drivers(drivers, Instant::now()).await;
        drop(memory_guard);
    }

    #[allow(
        clippy::too_many_lines,
        reason = "direct Hysteria2 establishment selects single-target preservation vs Q1 staggered Happy Eyeballs racing with deterministic loser teardown"
    )]
    async fn establish_direct_quic(
        &self,
        ctx: &Hy2DirectDialContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<
        (
            quinn::Endpoint,
            quinn::Connection,
            crate::PathLease,
            Option<Arc<SessionTasks>>,
        ),
        VlessRawFailure,
    > {
        let seed_target = self
            .resolve_initial_server(ctx.deadline, cancel, ctx.scope)
            .await?;
        let seed_remote = seed_target.pool_or_peer_socket_addr();
        let detour_domain = seed_target.detour_domain();
        let has_static_hopping_ips = self
            .inner
            .plan
            .hopping()
            .is_some_and(|hopping| !hopping.ips.is_empty());

        let candidates = if detour_domain.is_some() || has_static_hopping_ips {
            // Preserve static multi-IP hopping pool and detour-domain semantics untouched.
            vec![seed_remote]
        } else {
            let raw_candidates: &[SocketAddr] = match &seed_target {
                crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. }
                    if !candidates.is_empty() =>
                {
                    candidates
                }
                _ => std::slice::from_ref(&seed_remote),
            };
            let selected = crate::dial_failover::select_failover_socket_addrs_with_strategy(
                raw_candidates,
                self.inner.ip_strategy,
            );
            if selected.is_empty() {
                vec![seed_remote]
            } else {
                selected
            }
        };

        if candidates.len() <= 1 {
            let target_remote = candidates.first().copied().unwrap_or(seed_remote);
            ctx.resources
                .reserve_window(
                    &self.inner.memory_budget,
                    ctx.cost,
                    "hysteria2",
                    self.inner.platform.outbound_tag(),
                )
                .await?;
            let DialedTransport {
                remote,
                endpoint_socket,
                initial_lease,
                hopping_guard,
            } = self
                .dial_direct_candidate_socket(
                    target_remote,
                    detour_domain.as_ref(),
                    ctx.sock_quic,
                    ctx.authority,
                    ctx.deadline,
                    cancel,
                    ctx.scope,
                    ctx.driver_tasks,
                )
                .await?;
            if let Some(hopper) = hopping_guard
                && ctx.resources.install_hopper(hopper).is_err()
            {
                return Err(failure(Phase::Connect, Kind::Internal));
            }
            let endpoint_config = if ctx.chrome_parrot {
                quinn::EndpointConfig::chrome_parrot()
            } else {
                quinn::EndpointConfig::default()
            };
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                endpoint_config,
                None,
                endpoint_socket,
                ctx.driver_tasks.clone(),
            )
            .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            let conn = self
                .handshake_candidate_quic(
                    &endpoint,
                    remote,
                    &initial_lease,
                    ctx.transport,
                    ctx.known_expired,
                    ctx.attempt_hs_deadline(),
                    cancel,
                )
                .await?;
            return Ok((endpoint, conn, initial_lease, None));
        }

        let policy = crate::quic_happy_eyeballs::QuicHappyEyeballsPolicy::default();
        let detour_domain_ref = detour_domain.as_ref();
        let race_result = crate::quic_happy_eyeballs::race_quic_candidates(
            candidates,
            policy,
            ctx.deadline,
            cancel,
            self.inner.pool.stop_signal(),
            |cand_remote, attempt_cancel, is_staggered| async move {
                let memory_guard = if is_staggered {
                    let Some(guard) = self.inner.memory_budget.try_reserve(ctx.cost) else {
                        return Err(Hy2RaceAttemptError {
                            failure: failure(
                                Phase::Connect,
                                Kind::Platform(PlatformNetworkError::QuicMemoryLimit),
                            ),
                            denial: None,
                        });
                    };
                    guard
                } else {
                    let handoff = tokio::select! {
                        biased;
                        () = self.inner.pool.stop_signal().cancelled() => {
                            Err(failure(Phase::Connect, Kind::Cancelled))
                        }
                        () = attempt_cancel.cancelled() => {
                            Err(failure(Phase::Connect, Kind::Cancelled))
                        }
                        res = ctx
                            .resources
                            .claim_window_handoff(&self.inner.memory_budget, ctx.cost) => res.map_err(VlessRawFailure::from),
                    };
                    if let Err(err) = handoff {
                        return Err(Hy2RaceAttemptError {
                            failure: err,
                            denial: None,
                        });
                    }
                    match self.inner.memory_budget.reserve(ctx.cost) {
                        Ok(guard) => guard,
                        Err(denial) => {
                            return Err(Hy2RaceAttemptError {
                                failure: failure(
                                    Phase::Connect,
                                    Kind::Platform(PlatformNetworkError::QuicMemoryLimit),
                                ),
                                denial: Some(denial),
                            });
                        }
                    }
                };

                let attempt_drivers = ctx.resources.spawn_race_drivers();

                let dialed = match self
                    .dial_direct_candidate_socket(
                        cand_remote,
                        detour_domain_ref,
                        ctx.sock_quic,
                        ctx.authority,
                        ctx.deadline,
                        &attempt_cancel,
                        ctx.scope,
                        &attempt_drivers,
                    )
                    .await
                {
                    Ok(dialed) => dialed,
                    Err(err) => {
                        Self::cleanup_hy2_candidate(
                            ctx.resources,
                            None,
                            None,
                            None,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        return Err(Hy2RaceAttemptError {
                            failure: err,
                            denial: None,
                        });
                    }
                };

                let DialedTransport {
                    remote,
                    endpoint_socket,
                    initial_lease,
                    hopping_guard,
                } = dialed;
                if let Some(ref hopper) = hopping_guard {
                    ctx.resources.register_race_hopper(hopper);
                }

                let endpoint_config = if ctx.chrome_parrot {
                    quinn::EndpointConfig::chrome_parrot()
                } else {
                    quinn::EndpointConfig::default()
                };
                let endpoint = match quinn::Endpoint::new_with_abstract_socket(
                    endpoint_config,
                    None,
                    endpoint_socket,
                    attempt_drivers.clone(),
                ) {
                    Ok(endpoint) => endpoint,
                    Err(err) => {
                        Self::cleanup_hy2_candidate(
                            ctx.resources,
                            None,
                            None,
                            hopping_guard,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        return Err(Hy2RaceAttemptError {
                            failure: VlessRawFailure::io(Phase::Connect, &err),
                            denial: None,
                        });
                    }
                };

                match self
                    .handshake_candidate_quic(
                        &endpoint,
                        remote,
                        &initial_lease,
                        ctx.transport,
                        ctx.known_expired,
                        ctx.attempt_hs_deadline(),
                        &attempt_cancel,
                    )
                    .await
                {
                    Ok(conn)
                        if !attempt_cancel.is_cancelled()
                            && !cancel.is_cancelled()
                            && !self.inner.pool.stop_signal().is_cancelled() =>
                    {
                        Ok(Hy2EstablishedCandidate {
                            endpoint,
                            conn,
                            initial_lease,
                            hopping_guard,
                            drivers: attempt_drivers,
                            memory_guard,
                        })
                    }
                    Ok(conn) => {
                        Self::cleanup_hy2_candidate(
                            ctx.resources,
                            Some(conn),
                            Some(endpoint),
                            hopping_guard,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        Err(Hy2RaceAttemptError {
                            failure: failure(Phase::Connect, Kind::Cancelled),
                            denial: None,
                        })
                    }
                    Err(err) => {
                        Self::cleanup_hy2_candidate(
                            ctx.resources,
                            None,
                            Some(endpoint),
                            hopping_guard,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        Err(Hy2RaceAttemptError {
                            failure: err,
                            denial: None,
                        })
                    }
                }
            },
            |err: &Hy2RaceAttemptError| {
                crate::quic_happy_eyeballs::classify_vless_quic_failure(&err.failure)
            },
            |extra: Hy2EstablishedCandidate| async move {
                Self::cleanup_hy2_candidate(
                    ctx.resources,
                    Some(extra.conn),
                    Some(extra.endpoint),
                    extra.hopping_guard,
                    &extra.drivers,
                    extra.memory_guard,
                )
                .await;
            },
        )
        .await;

        match race_result {
            Ok(winner) => {
                ctx.resources
                    .install_window(&self.inner.memory_budget, ctx.cost, winner.memory_guard)?;
                if let Some(hopper) = winner.hopping_guard {
                    ctx.resources.unregister_race_hopper(&hopper);
                    if ctx.resources.install_hopper(hopper).is_err() {
                        return Err(failure(Phase::Connect, Kind::Internal));
                    }
                }
                Ok((
                    winner.endpoint,
                    winner.conn,
                    winner.initial_lease,
                    Some(winner.drivers),
                ))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Cancelled) => {
                Err(failure(Phase::Connect, Kind::Cancelled))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Deadline) => {
                Err(failure(Phase::Connect, Kind::Deadline))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::NoCandidates) => {
                Err(failure(Phase::Connect, Kind::Internal))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Attempt(err)) => {
                if err.failure.kind == Kind::Platform(PlatformNetworkError::QuicMemoryLimit)
                    && let Some(denial) = err.denial
                {
                    self.inner.memory_budget.record_rejection(
                        denial,
                        "hysteria2",
                        "client",
                        self.inner.platform.outbound_tag(),
                    );
                }
                Err(err.failure)
            }
        }
    }

    async fn resolve_initial_server(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<crate::server_resolution::ResolvedServerTarget, VlessRawFailure> {
        let Some(ep) = self.inner.plan.endpoint() else {
            return Err(failure(Phase::Connect, Kind::Internal));
        };
        let Some(resolver) = self.inner.server_resolver.as_ref() else {
            return Err(failure(Phase::Connect, Kind::Internal));
        };
        match resolver.resolve_target(deadline, cancel, scope).await {
            Ok(target) => Ok(target),
            Err(crate::TcpDispatchError::DnsFailure)
                if self.inner.resolution_backend.is_none()
                    && self.inner.plan.discovery().is_none() =>
            {
                let AddressPlan::Domain(domain) = &ep.address else {
                    return Err(failure(Phase::Connect, Kind::Internal));
                };
                let dom_s = domain.as_str().to_owned();
                let dom_name = weneed_routing_core::DomainName::new(domain.clone())
                    .map_err(|_| failure(Phase::Connect, Kind::Internal))?;
                let raw_addrs: Vec<SocketAddr> = tokio::select! {
                    biased;
                    () = self.inner.pool.stop_signal().cancelled() => {
                        return Err(failure(Phase::Connect, Kind::Cancelled));
                    }
                    () = cancel.cancelled() => {
                        return Err(failure(Phase::Connect, Kind::Cancelled));
                    }
                    () = tokio::time::sleep_until(deadline.into()) => {
                        return Err(failure(Phase::Connect, Kind::Deadline));
                    }
                    res = tokio::net::lookup_host((dom_s, ep.port)) => {
                        res.map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?.collect()
                    }
                };
                let candidates: Box<[SocketAddr]> =
                    crate::dial_failover::select_failover_socket_addrs_with_strategy(
                        &raw_addrs,
                        self.inner.ip_strategy,
                    )
                    .into_boxed_slice();
                let addr = candidates
                    .first()
                    .copied()
                    .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;
                Ok(crate::server_resolution::ResolvedServerTarget::Socket {
                    addr,
                    candidates,
                    effective_host: weneed_routing_core::Host::Domain(dom_name),
                    scope,
                })
            }
            Err(crate::TcpDispatchError::Cancelled) => Err(failure(Phase::Connect, Kind::Cancelled)),
            Err(crate::TcpDispatchError::DeadlineExceeded) => {
                Err(failure(Phase::Connect, Kind::Deadline))
            }
            Err(crate::TcpDispatchError::Platform(err)) => Err(platform_error(err)),
            Err(_) => Err(failure(Phase::Connect, Kind::Internal)),
        }
    }

    fn select_sni_host(&self, remote: &SocketAddr) -> String {
        if let Some(sni) = self
            .inner
            .plan
            .tls()
            .server_name
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            return sni.to_owned();
        }
        if let Some(ep) = self.inner.plan.endpoint() {
            match &ep.address {
                AddressPlan::Domain(domain) => return domain.as_str().to_owned(),
                AddressPlan::Ip(_) => return remote.ip().to_string(),
            }
        }
        if let Some(realm) = self.inner.plan.realm() {
            return realm.server_origin().host.to_string();
        }
        remote.ip().to_string()
    }

    fn prepare_udp_socket(
        &self,
        remote: SocketAddr,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<PreparedUdpSocket, VlessRawFailure> {
        self.inner
            .platform
            .prepare_shared_quic_udp(
                PlatformNetworkPurpose::Hysteria2Udp,
                remote,
                self.inner.dial_sources.for_address(remote.ip()),
                deadline,
                cancel,
                scope,
            )
            .map_err(platform_error)
    }

    /// Opens a scoped Hysteria 2 TCP relay stream to `target`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if TCP relay is disabled, QUIC establishment fails, or the target is rejected.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Hysteria2UploadReady, VlessRawFailure> {
        let err_facts = Arc::clone(&facts);
        async move {
            if !self.inner.plan.tcp_relay() {
                return Err(failure(Phase::Connect, Kind::Internal));
            }
            let session = self.get_or_connect(deadline, cancel, scope).await?;
            let (session, (mut send, mut recv)) = if let Ok(pair) = session.conn.open_bi().await {
                (session, pair)
            } else {
                session.retired.store(true, Ordering::Release);
                let retry_session = self.get_or_connect(deadline, cancel, scope).await?;
                let pair = retry_session
                    .conn
                    .open_bi()
                    .await
                    .map_err(|e| VlessRawFailure::io(Phase::Connect, &io::Error::other(e.to_string())))?;
                (retry_session, pair)
            };
            let target_str = format_destination(target);
            let req_wire = encode_tcp_request(&target_str)
                .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            send.write_all(&req_wire)
                .await
                .map_err(|e| VlessRawFailure::io(Phase::Connect, &io::Error::other(e.to_string())))?;

            let established = if self.inner.plan.fast_open() {
                false
            } else {
                let (ok, msg) = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(failure(Phase::Authentication, Kind::Cancelled)),
                    res = tokio::time::timeout_at(deadline.into(), read_tcp_response(&mut recv)) => match res {
                        Ok(Ok(tuple)) => tuple,
                        Ok(Err(e)) => return Err(VlessRawFailure::io(Phase::Authentication, &e)),
                        Err(_) => return Err(failure(Phase::Authentication, Kind::Deadline)),
                    },
                };
                if !ok {
                    let _ = send.reset(0u32.into());
                    let _ = msg;
                    return Err(failure(Phase::Authentication, Kind::Authentication));
                }
                true
            };

            let sid = send.id().index();
            let flow = Arc::new(self.inner.pool.retain_stream(session));
            Ok(Hysteria2UploadReady {
                reader: Hysteria2ClientReader {
                    _flow: Arc::clone(&flow),
                    recv,
                    established,
                    facts: Arc::clone(&facts),
                    counters: Arc::clone(&self.inner.counters),
                },
                writer: Hysteria2ClientWriter {
                    _flow: flow,
                    send,
                    session_id: format!("hy2-{sid}"),
                    facts,
                    counters: Arc::clone(&self.inner.counters),
                    finished_upload: None,
                    closed: false,
                },
                network_lease_id: None,
            })
        }
        .await
        .map_err(|err| crate::vless_raw_state::record_protocol_failure(&err_facts, err, "hysteria2"))
    }

    /// Opens a Hysteria 2 UDP session over the pooled QUIC connection.
    ///
    /// # Errors
    /// Returns [`UdpDispatchError`] if UDP relay is disabled locally or by the peer, or session setup fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_udp(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        if !self.inner.plan.udp_relay() {
            return Err(UdpDispatchError::Unsupported);
        }
        let session = self
            .get_or_connect(deadline, cancel, scope)
            .await
            .map_err(UdpDispatchError::from_carrier_failure)?;
        if !session.server_udp_enabled {
            return Err(UdpDispatchError::Unsupported);
        }
        let session_id = session.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(128);
        session
            .udp_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session_id, tx);
        let target_str = format_destination(target);
        let max_dgram = session
            .conn
            .max_datagram_size()
            .unwrap_or(DEFAULT_MAX_DATAGRAM_FRAME_SIZE);
        let configured_cap = self
            .inner
            .plan
            .max_udp_payload_bytes()
            .map_or(DEFAULT_MAX_DATAGRAM_FRAME_SIZE, usize::from);
        let effective_max_dgram = max_dgram.min(configured_cap);
        let flow = Arc::new(self.inner.pool.retain_stream(session));
        Ok(UdpConnection::from_boxed(Box::new(Hy2UdpConnection {
            reader: Hysteria2UdpReader {
                flow: Arc::clone(&flow),
                session_id,
                rx,
            },
            writer: Hysteria2UdpWriter {
                session_id,
                target_addr: target_str,
                effective_max_dgram,
                flow,
            },
        })))
    }
}

#[cfg(feature = "udp-relay")]
struct Hy2UdpReaderAdapter(Hysteria2UdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpReader for Hy2UdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move { self.0.recv().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct Hy2UdpWriterAdapter(Hysteria2UdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpWriter for Hy2UdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.send(payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct Hy2MultiReaderAdapter(Hysteria2UdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for Hy2MultiReaderAdapter {
    fn recv_with_addr(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(async move { self.0.recv_with_addr().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct Hy2MultiWriterAdapter(Hysteria2UdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for Hy2MultiWriterAdapter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.send_to(target, payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct Hy2UdpConnection {
    reader: Hysteria2UdpReader,
    writer: Hysteria2UdpWriter,
}

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpConnection for Hy2UdpConnection {
    fn lease(&self) -> Option<crate::PathLease> {
        None
    }
    fn split_boxed(
        self: Box<Self>,
    ) -> (crate::udp_hooks::UdpReader, crate::udp_hooks::UdpWriter) {
        let conn = *self;
        (
            crate::udp_hooks::UdpReader::new(Box::new(Hy2UdpReaderAdapter(conn.reader))),
            crate::udp_hooks::UdpWriter::new(Box::new(Hy2UdpWriterAdapter(conn.writer))),
        )
    }
    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<
        (
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpReader>,
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpWriter>,
        ),
        Box<dyn crate::udp_hooks::ProtocolUdpConnection>,
    > {
        let conn = *self;
        Ok((
            Box::new(Hy2MultiReaderAdapter(conn.reader)),
            Box::new(Hy2MultiWriterAdapter(conn.writer)),
        ))
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send) {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

fn initial_client_strategy(plan: &NativeHysteria2OutboundPlan) -> CongestionStrategy {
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

fn select_client_cc_strategy(
    plan: &NativeHysteria2OutboundPlan,
    server_rx_hdr: Option<&str>,
) -> CongestionStrategy {
    let client_max_tx_bytes = mbps_to_bps(plan.up_mbps());
    if let Some(raw) = server_rx_hdr
        && raw.trim().eq_ignore_ascii_case("auto")
    {
        return initial_client_strategy(plan);
    }
    let server_rx_bytes = parse_cc_rx_header(server_rx_hdr).unwrap_or(0);
    let actual_tx_bytes = if client_max_tx_bytes == 0 {
        0
    } else if server_rx_bytes > 0 && server_rx_bytes < client_max_tx_bytes {
        server_rx_bytes
    } else {
        client_max_tx_bytes
    };
    if actual_tx_bytes > 0 {
        CongestionStrategy::Brutal {
            target_bps: actual_tx_bytes.saturating_mul(8),
            disable_loss_compensation: plan.disable_loss_compensation(),
        }
    } else {
        initial_client_strategy(plan)
    }
}

fn negotiate_client_cc(
    plan: &NativeHysteria2OutboundPlan,
    server_rx_hdr: Option<&str>,
    cc_handle: &SwitchableCongestionHandle,
) {
    cc_handle.switch_to(select_client_cc_strategy(plan, server_rx_hdr));
}

pub struct Hysteria2UploadReady {
    pub reader: Hysteria2ClientReader,
    pub writer: Hysteria2ClientWriter,
    network_lease_id: Option<u64>,
}

impl Hysteria2UploadReady {
    #[must_use]
    pub const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }
}

pub struct Hysteria2ClientReader {
    _flow: Arc<ActiveFlow>,
    recv: quinn::RecvStream,
    established: bool,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
}

impl NativeSocksRead for Hysteria2ClientReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if !self.established {
            let (ok, msg) = crate::vless_raw_io::observed(
                read_tcp_response(&mut self.recv),
                &self.counters.reads,
            )
            .await?;
            if !ok {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    if msg.is_empty() {
                        "hysteria2 target rejected".to_owned()
                    } else {
                        msg
                    },
                ));
            }
            self.established = true;
        }
        match crate::vless_raw_io::observed(self.recv.read(output), &self.counters.reads).await {
            Ok(Some(n)) => {
                self.facts.update(|s| {
                    s.payload_read_bytes += n as u64;
                });
                Ok(n)
            }
            Ok(None) => Ok(0),
            Err(err) => Err(io::Error::other(format!("QUIC recv error: {err}"))),
        }
    }
}

pub struct Hysteria2ClientWriter {
    _flow: Arc<ActiveFlow>,
    send: quinn::SendStream,
    session_id: String,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    finished_upload: Option<VlessRawUploadEnd>,
    closed: bool,
}

impl Hysteria2ClientWriter {
    fn send_fin(&mut self) -> VlessRawUploadEnd {
        if let Some(obs) = self.finished_upload {
            return obs;
        }
        let _ = self.send.finish();
        let at = Instant::now();
        self.facts.update(|s| s.write_shutdown_at = Some(at));
        let obs = VlessRawUploadEnd::Hysteria2StreamClosed { at };
        self.finished_upload = Some(obs);
        obs
    }
}

impl NativeSocksWrite for Hysteria2ClientWriter {
    fn session_id(&self) -> Option<&str> {
        Some(&self.session_id)
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = crate::vless_raw_io::observed(self.send.write(input), &self.counters.writes)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        self.facts.update(|s| {
            s.payload_write_accepted_bytes += n as u64;
            s.payload_write_uncertain_bytes = None;
            if s.first_payload_write_at.is_none() {
                s.first_payload_write_at = Some(Instant::now());
            }
        });
        Ok(n)
    }


    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "NativeSocksWrite trait requires async close_session; QUIC stream finish is synchronous"
    )]
    async fn close_session(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let _ = self.send_fin();
        Ok(())
    }

    fn abort_session(&self) {
        self.facts.cancellation.cancel();
    }
}

impl NativeStreamingWrite for Hysteria2ClientWriter {
    type EndObservation = VlessRawUploadEnd;

    fn whole_connection_close(&self) -> bool {
        false
    }

    fn response_end_stops_upload(&self) -> bool {
        false
    }

    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "NativeStreamingWrite trait requires async finish_upload; QUIC stream finish is synchronous"
    )]
    async fn finish_upload(&mut self) -> io::Result<VlessRawUploadEnd> {
        Ok(self.send_fin())
    }
}

impl CaptureNativeWrite<Hysteria2ClientWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &Hysteria2ClientWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.capture_writer_facts(&writer.facts, admitted_at)
    }
}

impl StreamingRelayReport<Hysteria2ClientWriter> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }

    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }

    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}

#[cfg(feature = "udp-relay")]
pub struct Hysteria2UdpReader {
    flow: Arc<ActiveFlow>,
    session_id: u32,
    rx: mpsc::Receiver<(String, Vec<u8>)>,
}

#[cfg(feature = "udp-relay")]
impl Hysteria2UdpReader {
    /// Receives the next reassembled UDP payload for this session.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::UnexpectedEof`] when the session channel closes.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        weneed_quic_transport::runtime::receive_packet(&self.flow.session().conn, &mut self.rx)
            .await
            .map(|(_, payload)| payload)
    }

    /// Receives one reassembled UDP datagram preserving the peer source address
    /// for shared multi-target Full-Cone / `udpAssociationMode` handling.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::UnexpectedEof`] when the session channel closes.
    pub async fn recv_with_addr(&mut self) -> io::Result<(Destination, Vec<u8>)> {
        loop {
            let (addr_str, payload) =
                weneed_quic_transport::runtime::receive_packet(&self.flow.session().conn, &mut self.rx).await?;
            let Ok(dest) = parse_destination(&addr_str, Network::Udp) else {
                continue;
            };
            let canonical = match dest.host() {
                Host::Ip(ip) => {
                    Destination::new(Network::Udp, Host::Ip(ip.to_canonical()), dest.port())
                }
                Host::Domain(_) => dest,
            };
            return Ok((canonical, payload));
        }
    }
}

#[cfg(feature = "udp-relay")]
impl Drop for Hysteria2UdpReader {
    fn drop(&mut self) {
        self.flow.session().udp_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.session_id);
    }
}

#[cfg(feature = "udp-relay")]
pub struct Hysteria2UdpWriter {
    session_id: u32,
    target_addr: String,
    effective_max_dgram: usize,
    flow: Arc<ActiveFlow>,
}

#[cfg(feature = "udp-relay")]
impl Hysteria2UdpWriter {
    /// Sends one UDP payload to this writer's default target address.
    ///
    /// # Errors
    /// Returns an I/O error if fragmentation fails or sending QUIC datagrams fails.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "Public async UDP writer API matches sibling protocol writers called with .await"
    )]
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        let pid = self.flow.session().next_packet_id.fetch_add(1, Ordering::Relaxed);
        let chunks = encode_fragmented_udp(
            self.session_id,
            pid,
            &self.target_addr,
            payload,
            self.effective_max_dgram,
        )?;
        for chunk in chunks {
            self.flow.session()
                .conn
                .send_datagram(chunk)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        }
        Ok(())
    }

    /// Sends one UDP datagram addressed to `target` over this shared Hysteria 2 `session_id`.
    ///
    /// # Errors
    /// Returns an I/O error if fragmentation fails or sending QUIC datagrams fails.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "Public async UDP writer API matches sibling protocol writers called with .await"
    )]
    pub async fn send_to(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        let target_addr = format_destination(target);
        let pid = self.flow.session().next_packet_id.fetch_add(1, Ordering::Relaxed);
        let chunks = encode_fragmented_udp(
            self.session_id,
            pid,
            &target_addr,
            payload,
            self.effective_max_dgram,
        )?;
        for chunk in chunks {
            self.flow.session()
                .conn
                .send_datagram(chunk)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        }
        Ok(())
    }

    /// Unregisters this UDP session from the pooled QUIC connection.
    ///
    /// # Errors
    /// Currently infallible; returns `io::Result` for parity with async UDP writer APIs.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "Public async UDP writer API matches sibling protocol writers called with .await"
    )]
    pub async fn close(&mut self) -> io::Result<()> {
        self.flow.session()
            .udp_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.session_id);
        Ok(())
    }
}

fn failure(phase: Phase, kind: Kind) -> VlessRawFailure {
    VlessRawFailure::new(phase, kind).with_protocol("hysteria2")
}

fn platform_error(err: PlatformNetworkError) -> VlessRawFailure {
    failure(Phase::Connect, Kind::Platform(err))
}

fn is_auth_gen_stale(tls_auth_gen: Option<&(Arc<AtomicU64>, u64)>) -> bool {
    tls_auth_gen.is_some_and(|(handle, snap)| handle.load(Ordering::Acquire) != *snap)
}

fn is_cert_not_after_expired(not_after_secs: i64, now_secs: i64) -> bool {
    not_after_secs != i64::MAX && now_secs >= not_after_secs
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};

    fn parse_hy2_outbound(outbound_val: &serde_json::Value) -> NativeHysteria2OutboundPlan {
        let cfg = parse_native_config_json(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "dns": {
                    "resolvers": [{"tag": "bootstrap", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}],
                    "final": "bootstrap"
                },
                "inbound": [{
                    "tag": "s-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080},
                    "settings": {"udpRelay": false}
                }],
                "outbound": [outbound_val],
                "route": {"final": "hy2-test"}
            })
            .to_string(),
        )
        .unwrap();
        match cfg.outbounds()[0].protocol() {
            OutboundProtocolPlan::Hysteria2(p) => p.clone(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn tls_auth_gen_and_not_after_expiration_trigger_retirement() {
        let handle = Arc::new(AtomicU64::new(7));
        let snap = (Arc::clone(&handle), 7);
        assert!(!is_auth_gen_stale(Some(&snap)));
        handle.store(8, Ordering::Release);
        assert!(is_auth_gen_stale(Some(&snap)));
        assert!(!is_auth_gen_stale(None));

        let now_secs = system_now_unix_ms().div_euclid(1000);
        assert!(!is_cert_not_after_expired(i64::MAX, now_secs));
        assert!(is_cert_not_after_expired(now_secs, now_secs));
        assert!(is_cert_not_after_expired(now_secs - 60, now_secs));
        assert!(!is_cert_not_after_expired(now_secs + 3600, now_secs));
    }

    #[test]
    fn cert_expiry_and_endpoint_clock_react_to_ntp_offset() {
        let plan = parse_hy2_outbound(&json!({
            "tag": "hy2-test",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {"serverName": "example.com", "insecure": true}
            },
            "settings": {"password": "pw"}
        }));
        let ep = Hysteria2OutboundEndpoint::prepare(
            &plan,
            crate::quic_endpoint::QuicEndpointPrepareContext {
                dial_options: None,
                platform: PlatformNetwork::default(),
                counters: Arc::new(RawCounters::default()),
                resolution_backend: None,
                selector: Arc::new(weneed_routing_core::FirstAddress),
                general_quic: NativeQuicGeneralPlan::default(),
                quic_limits: GeneralQuicLimits::default(),
            },
        )
        .unwrap();

        let host_secs = system_now_unix_ms().div_euclid(1000);
        let cert_not_after = host_secs + 600;
        assert!(!is_cert_not_after_expired(cert_not_after, ep.now_unix_secs()));

        // Positive NTP offset (+3600s) pushes effective time past notAfter -> expired.
        let clock = Arc::new(NtpClock::new(true));
        clock.apply_sample(3_600_000, host_secs * 1000, 3);
        ep.set_ntp_clock(Some(Arc::clone(&clock)));
        assert!(is_cert_not_after_expired(cert_not_after, ep.now_unix_secs()));

        // Negative NTP offset (-3600s) brings a host-expired cert back inside validity window.
        clock.apply_sample(-3_600_000, host_secs * 1000, 3);
        assert!(!is_cert_not_after_expired(host_secs - 600, ep.now_unix_secs()));
    }

    #[test]
    fn session_tickets_false_and_ech_prepare_client_endpoint() {
        let plan_no_tickets = parse_hy2_outbound(&json!({
            "tag": "hy2-test",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "example.com",
                    "sessionTickets": false,
                    "ech": {"enabled": true, "domainResolver": "bootstrap"},
                    "insecure": true
                }
            },
            "settings": {"password": "pw"}
        }));
        let ep = Hysteria2OutboundEndpoint::prepare(
            &plan_no_tickets,
            crate::quic_endpoint::QuicEndpointPrepareContext {
                dial_options: None,
                platform: PlatformNetwork::default(),
                counters: Arc::new(RawCounters::default()),
                resolution_backend: None,
                selector: Arc::new(weneed_routing_core::FirstAddress),
                general_quic: NativeQuicGeneralPlan::default(),
                quic_limits: GeneralQuicLimits::default(),
            },
        )
        .unwrap();
        assert!(!ep.inner.plan.session_tickets());
        assert!(ep.inner.local_resumption.is_none());
        assert!(ep.inner.ech.is_some());

        // known_expired resets earliest_peer_not_after to i64::MAX
        ep.inner.earliest_peer_not_after.store(12345, Ordering::Release);
        let transport = Arc::new(quinn::TransportConfig::default());
        assert!(
            ep.build_quinn_client_cfg(&ep.inner.base_tls_config, transport, true)
                .is_ok()
        );
        assert_eq!(ep.inner.earliest_peer_not_after.load(Ordering::Acquire), i64::MAX);
    }

    #[test]
    fn negotiate_client_cc_auto_preserves_configured_adaptive_congestion() {
        let cubic_plan = parse_hy2_outbound(&json!({
            "tag": "hy2-test",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"insecure": true}},
            "settings": {
                "password": "pw",
                "upMbps": 100,
                "congestion": {"type": "cubic"}
            }
        }));
        assert!(matches!(
            select_client_cc_strategy(&cubic_plan, Some("auto")),
            CongestionStrategy::Cubic { .. }
        ));
        assert!(matches!(
            select_client_cc_strategy(&cubic_plan, Some("AUTO")),
            CongestionStrategy::Cubic { .. }
        ));
        // Positive numeric server RX still selects Brutal capped by server RX.
        assert!(matches!(
            select_client_cc_strategy(&cubic_plan, Some("1250000")),
            CongestionStrategy::Brutal { target_bps: 10_000_000, .. }
        ));

        let bbr_custom = parse_hy2_outbound(&json!({
            "tag": "hy2-test",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"insecure": true}},
            "settings": {
                "password": "pw",
                "upMbps": 50,
                "congestion": {
                    "type": "bbr",
                    "bbrProfile": "conservative",
                    "initialCwndPackets": 64
                }
            }
        }));
        match select_client_cc_strategy(&bbr_custom, Some("auto")) {
            CongestionStrategy::Bbr(cfg) => {
                assert_eq!(cfg.profile, BbrProfile::Conservative);
                assert_eq!(cfg.initial_cwnd_packets, 64);
            }
            other => panic!("expected custom BBR profile, got {other:?}"),
        }
    }

    #[test]
    fn client_cert_auto_reload_updates_live_not_after_without_recreating_endpoint() {
        use std::sync::atomic::AtomicU64 as TestAtomicU64;
        static NEXT_ID: TestAtomicU64 = TestAtomicU64::new(1);

        let dir = std::env::temp_dir().join(format!(
            "weneed-hy2-a10-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("client.crt");
        let key_path = dir.join("client.key");

        let der_to_pem = |label: &str, der: &[u8]| -> String {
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
        };

        let make_cert = |end_year: i32| -> (String, String) {
            let mut params = rcgen::CertificateParams::new(vec!["hy2-client.test".to_owned()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            params.not_after = rcgen::date_time_ymd(end_year, 1, 1);
            let kp = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&kp).unwrap();
            (
                der_to_pem("CERTIFICATE", cert.der().as_ref()),
                der_to_pem("PRIVATE KEY", &kp.serialize_der()),
            )
        };

        let (c1, k1) = make_cert(2030);
        std::fs::write(&cert_path, &c1).unwrap();
        std::fs::write(&key_path, &k1).unwrap();

        let reg = weneed_tls_certs::live_reload::LiveReloadRegistry::new(
            &weneed_config_adapter::NativeTrustPlan::default(),
        )
        .unwrap();
        let _reg_guard = weneed_tls_certs::live_reload::enter_prepare_scope(&reg);

        let plan = parse_hy2_outbound(&json!({
            "tag": "hy2-test",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "insecure": true,
                    "clientCert": {
                        "certFile": cert_path.to_str().unwrap(),
                        "keyFile": key_path.to_str().unwrap(),
                        "autoReload": true
                    }
                }
            },
            "settings": {"password": "pw"}
        }));
        let ep = Hysteria2OutboundEndpoint::prepare(
            &plan,
            crate::quic_endpoint::QuicEndpointPrepareContext {
                dial_options: None,
                platform: PlatformNetwork::default(),
                counters: Arc::new(RawCounters::default()),
                resolution_backend: None,
                selector: Arc::new(weneed_routing_core::FirstAddress),
                general_quic: NativeQuicGeneralPlan::default(),
                quic_limits: GeneralQuicLimits::default(),
            },
        )
        .unwrap();

        let na1 = ep.current_client_cert_not_after().expect("initial notAfter");

        // Rotate client cert on disk to a much later notAfter (year 2035) and trigger poll.
        let (c2, k2) = make_cert(2035);
        std::fs::write(&cert_path, &c2).unwrap();
        std::fs::write(&key_path, &k2).unwrap();
        let _ = reg.poll_once();

        let na2 = ep.current_client_cert_not_after().expect("rotated notAfter");
        assert!(
            na2 > na1 + 365 * 86_400,
            "expected live notAfter to advance after clientCert rotation: before={na1} after={na2}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
#[path = "happy_eyeballs_tests.rs"]
mod happy_eyeballs_tests;
