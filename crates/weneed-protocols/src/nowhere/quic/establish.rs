// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Physical QUIC dial failover, `MorphUdpSocket` + `HoppingUdpSocket` assembly,
//! explicit `QuicMemoryBudget` reservation, ECH retry, and TLS 1.3 + Stream 0
//! `AuthFrame` handshake establishment for Nowhere (`NW3`).

#[cfg(feature = "udp-relay")]
use crate::dial_detour_hooks::PlatformNetworkDetourExt as _;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::AsyncUdpSocket;
use tokio::io::AsyncReadExt;
use weneed_config_adapter::{
    DirectDialSources, NativeNowhereOutboundPlan, NativeQuicGeneralPlan, NativeQuicHoppingPlan,
    OutboundHandlerPlan, RawTlsClientPlan, SendThroughAddressPlan,
};
use weneed_nowhere_wire::auth::{AuthKeys, AuthRole, AuthTransport};
use weneed_nowhere_wire::morph::{MorphCipher, MorphGrade, MorphKeys, MorphPreludePolicy};
use weneed_quic_transport::runtime::{
    STOP_BUDGET, SessionIo, SessionResources, SocketTracker, Tasks as SessionTasks,
};
use weneed_quic_transport::{
    HopDialFn, HoppingController, QuicMemoryBudget, QuicMemoryGuard, sample_hop_destination,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DomainName;
use weneed_tls_certs::client_tls_verifier::effective_client_sni_string;
use weneed_tls_certs::ech_client::PreparedClientEch;
use weneed_tls_certs::raw_tls_config::{
    ClientTlsSessionGuard, ClientTlsSessionTemplate, prepared_client_meta,
};

use super::super::address::{map_morph_cipher, map_morph_grade, map_morph_prelude};
use super::super::morph_udp::MorphUdpSocket;
use super::client::{Session, SessionLifetime};
#[cfg(feature = "udp-relay")]
use super::routes::Table;
use super::transport;
use crate::quic_happy_eyeballs::{
    QuicAttemptFailureClass, QuicHappyEyeballsPolicy, QuicRaceError, race_quic_candidates,
};
use crate::server_resolution::{ResolvedServerTarget, ServerEndpointResolver};
use crate::vless_raw_native::{
    PhysicalServer, RawEndpointPrepareContext, VlessRawPrepareError as PrepareError,
};
use crate::vless_raw_state::{
    VlessRawFailure as Failure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::{
    NetworkAuthority, PathLease, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
    ResolverScope,
};

const DEFAULT_HOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct QuicMorphPlan {
    grade: MorphGrade,
    cipher: MorphCipher,
    prelude: MorphPreludePolicy,
    keys: MorphKeys,
}

pub(super) struct PeerRoleParams {
    pub role: AuthRole,
    pub max_incoming_bidi_streams: u32,
    pub stop: CancellationToken,
}

pub(super) struct Peer {
    role: AuthRole,
    platform: PlatformNetwork,
    server: PhysicalServer,
    legacy_source: Option<IpAddr>,
    sources: DirectDialSources,
    tls_plan: RawTlsClientPlan,
    base_tls: Arc<rustls::ClientConfig>,
    ech: Option<PreparedClientEch>,
    tls_template: ClientTlsSessionTemplate,
    transport_cfg: Arc<quinn::TransportConfig>,
    endpoint_cfg: quinn::EndpointConfig,
    socket_quic: NativeQuicGeneralPlan,
    hopping: Option<NativeQuicHoppingPlan>,
    #[cfg(all(test, feature = "udp-relay"))]
    pub(super) endpoint_observer: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<quinn::Endpoint>>>,
    morph: Option<QuicMorphPlan>,
    handshake_timeout: Duration,
    max_open_streams: u32,
    automatic_keep_alive: Option<Duration>,
    #[cfg(feature = "udp-relay")]
    udp_queue_bytes: u64,
    #[cfg(feature = "udp-relay")]
    initial_packet_size_bytes: u16,
    cost: u64,
    memory: Arc<QuicMemoryBudget>,
    auth_keys: AuthKeys,
    stop: CancellationToken,
}

struct DialedUdpTransport {
    canonical_remote: SocketAddr,
    endpoint_socket: Arc<dyn AsyncUdpSocket>,
    initial_lease: PathLease,
    hopper: Option<Arc<HoppingController>>,
}

struct EstablishedWinner {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    tls_guard: ClientTlsSessionGuard,
    initial_lease: PathLease,
    hopper: Option<Arc<HoppingController>>,
    drivers: Option<Arc<SessionTasks>>,
    memory_guard: QuicMemoryGuard,
}

#[derive(Clone, Copy)]
struct UdpDialContext<'a> {
    authority: &'a NetworkAuthority,
    deadline: Instant,
    cancel: &'a CancellationToken,
    scope: Option<ResolverScope>,
}

pub(super) fn platform_failure(cause: PlatformNetworkError) -> Failure {
    Failure::new(Phase::Connect, Kind::Platform(cause))
}

pub(super) fn cancelled_failure() -> Failure {
    Failure::new(Phase::Connect, Kind::Cancelled)
}

fn classify_race_error(err: &Failure) -> QuicAttemptFailureClass {
    match err.kind {
        Kind::Cancelled | Kind::Deadline => QuicAttemptFailureClass::Fatal,
        Kind::Platform(PlatformNetworkError::QuicMemoryLimit) => {
            QuicAttemptFailureClass::MemoryLimit
        }
        Kind::Platform(
            PlatformNetworkError::NetworkAdmission(_) | PlatformNetworkError::Bind { .. },
        )
        | Kind::Io(
            io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable,
        ) => QuicAttemptFailureClass::LocalUnreachable,
        _ => QuicAttemptFailureClass::CandidateFailed,
    }
}

impl Peer {
    pub(super) fn prepare_with_role(
        outbound: &OutboundHandlerPlan,
        plan: &NativeNowhereOutboundPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        auth_keys: AuthKeys,
        morph_keys: MorphKeys,
        params: PeerRoleParams,
    ) -> Result<Arc<Self>, PrepareError> {
        let PeerRoleParams {
            role,
            max_incoming_bidi_streams,
            stop,
        } = params;
        let legacy_source = match outbound.send_through() {
            None => None,
            Some(s) if s.prefix().is_some() => {
                return Err(PrepareError::Unsupported("sendThrough prefix"));
            }
            Some(s) => match s.address() {
                SendThroughAddressPlan::Ip(ip) => Some(*ip),
                _ => {
                    return Err(PrepareError::Unsupported(
                        "sendThrough must be an IP literal",
                    ));
                }
            },
        };
        ctx.platform
            .validate_coverage(&[PlatformNetworkPurpose::NowhereQuic])
            .map_err(PrepareError::Platform)?;

        let q = plan
            .quic()
            .ok_or(PrepareError::Configuration("Nowhere QUIC settings missing"))?;
        let raw_tls = plan.tls();
        let meta = prepared_client_meta(raw_tls).map_err(PrepareError::TlsConfiguration)?;
        let ech = PreparedClientEch::prepare_raw(raw_tls, None, true, false)
            .map_err(PrepareError::TlsConfiguration)?;
        let tls_template = meta.session_template();
        let mut base_tls_cfg = (*meta.config).clone();
        // Nowhere strictly disables 0-RTT while preserving configured 1-RTT sessionTickets.
        base_tls_cfg.enable_early_data = false;

        let (transport_cfg, cost) = transport::build_client_transport_config(
            plan,
            ctx.quic_general,
            ctx.quic_limits,
            max_incoming_bidi_streams,
        )
        .ok_or(PrepareError::Configuration(
            "invalid Nowhere QUIC transport configuration",
        ))?;

        let morph_plan = plan.morph();
        let mut endpoint_cfg = quinn::EndpointConfig::default();
        transport::configure_endpoint_config(&mut endpoint_cfg, morph_plan.enabled)
            .map_err(|_| PrepareError::Configuration("invalid Nowhere QUIC endpoint MTU"))?;

        let morph = morph_plan.enabled.then(|| QuicMorphPlan {
            grade: map_morph_grade(morph_plan.grade),
            cipher: map_morph_cipher(morph_plan.cipher),
            prelude: map_morph_prelude(morph_plan.prelude),
            keys: morph_keys,
        });

        let dial_opts = outbound.dial_options();
        let pass_domain_to_detour =
            dial_opts.detour.is_some() && !dial_opts.has_explicit_domain_resolver;
        let server_ep = plan.server();
        let server = PhysicalServer::Endpoint(ServerEndpointResolver::new(
            server_ep.address.clone(),
            server_ep.port,
            plan.discovery().cloned(),
            plan.domain_resolver(),
            pass_domain_to_detour,
            true,
            dial_opts.ip_strategy,
            ctx.resolution_backend.clone(),
            Arc::clone(&ctx.selector),
            ctx.platform.network_authority().clone(),
        ));

        let memory = ctx
            .explicit_quic_memory()
            .or_else(|| {
                weneed_platform_net::connection_budget::current_resource_budgets()
                    .map(|global| Arc::clone(&global.quic_memory))
            })
            .unwrap_or_else(|| QuicMemoryBudget::new(ctx.quic_limits.max_memory_bytes));

        let socket_quic = NativeQuicGeneralPlan {
            gso: ctx.quic_general.gso && q.gso,
            ecn: ctx.quic_general.ecn,
        };

        Ok(Arc::new(Self {
            role,
            platform: ctx.platform.clone(),
            server,
            legacy_source,
            sources: plan.dial_sources(),
            tls_plan: raw_tls.clone(),
            base_tls: Arc::new(base_tls_cfg),
            ech,
            tls_template,
            transport_cfg: Arc::new(transport_cfg),
            endpoint_cfg,
            socket_quic,
            hopping: plan.hopping().cloned(),
            #[cfg(all(test, feature = "udp-relay"))]
            endpoint_observer: std::sync::Mutex::new(None),
            morph,
            handshake_timeout: plan.handshake_timeout(),
            max_open_streams: q.max_open_streams,
            automatic_keep_alive: q.configured_keep_alive_secs.is_none()
                .then(|| Duration::from_secs(u64::from(q.keep_alive_secs()))),
            #[cfg(feature = "udp-relay")]
            udp_queue_bytes: plan.effective_udp_queue_bytes(),
            #[cfg(feature = "udp-relay")]
            initial_packet_size_bytes: q.initial_packet_size_bytes,
            cost,
            memory,
            auth_keys,
            stop,
        }))
    }

    #[must_use]
    pub(super) const fn platform(&self) -> &PlatformNetwork {
        &self.platform
    }

    #[must_use]
    pub(super) const fn max_open_streams(&self) -> u32 {
        self.max_open_streams
    }

    fn connection_liveness(&self, connection: &quinn::Connection) -> weneed_quic_transport::runtime::OnDemandKeepAlive {
        use weneed_quic_transport::runtime::{OnDemandKeepAlive, automatic_interval};

        if self.role == AuthRole::Egress {
            // Registration itself is a live operation, even before the first
            // portal request. Keep the negotiated connection reachable.
            if let Some(ceiling) = self.automatic_keep_alive {
                let interval = automatic_interval(ceiling, connection.idle_timeout());
                connection.set_keep_alive_interval(Some(interval));
            }
            OnDemandKeepAlive::default()
        } else {
            OnDemandKeepAlive::new(connection, self.automatic_keep_alive)
        }
    }

    #[must_use]
    pub(super) const fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    fn source_for(&self, remote: SocketAddr) -> Option<IpAddr> {
        self.legacy_source
            .or_else(|| self.sources.for_address(remote.ip()))
    }

    fn wrap_morph_client(&self, sock: Arc<dyn AsyncUdpSocket>) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        match &self.morph {
            Some(m) => MorphUdpSocket::new_client(sock, m.grade, m.cipher, &m.keys, m.prelude)
                .map(|wrapped| wrapped as Arc<dyn AsyncUdpSocket>),
            None => Ok(sock),
        }
    }

    fn build_quinn_client_config(
        &self,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<quinn::ClientConfig, Failure> {
        let mut cloned = (**tls_cfg).clone();
        cloned.enable_early_data = false;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(cloned)
            .map_err(|_| Failure::new(Phase::Authentication, Kind::Tls))?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
        cfg.transport_config(Arc::clone(&self.transport_cfg));
        Ok(cfg)
    }

    async fn open_single_udp_socket(
        &self,
        destination: SocketAddr,
        #[cfg(feature = "udp-relay")] detour_domain: Option<&DomainName>,
        #[cfg(not(feature = "udp-relay"))] _detour_domain: Option<&DomainName>,
        dial_ctx: UdpDialContext<'_>,
        tracker: &SocketTracker,
    ) -> Result<(Arc<dyn AsyncUdpSocket>, PathLease), Failure> {
        #[cfg(feature = "udp-relay")]
        if let Some(detour) = self.platform.detour_dialer() {
            let (detour_sock, lease) = if let Some(domain) = detour_domain {
                let target = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Udp,
                    weneed_routing_core::Host::Domain(domain.clone()),
                    destination.port(),
                );
                detour
                    .open_quinn_udp_destination(
                        target,
                        destination,
                        dial_ctx.deadline,
                        dial_ctx.cancel,
                        dial_ctx.authority.clone(),
                    )
                    .await
                    .map_err(platform_failure)?
            } else {
                detour
                    .open_quinn_udp_socket(
                        destination,
                        dial_ctx.deadline,
                        dial_ctx.cancel,
                        dial_ctx.authority.clone(),
                    )
                    .await
                    .map_err(platform_failure)?
            };
            let registered_sock = tracker.track_udp_socket(detour_sock);
            let morphed = self
                .wrap_morph_client(registered_sock)
                .map_err(|e| Failure::io(Phase::Connect, &e))?;
            return Ok((morphed, lease));
        }

        let mut prepared = self
            .platform
            .prepare_shared_quic_udp(
                PlatformNetworkPurpose::NowhereQuic,
                destination,
                self.source_for(destination),
                dial_ctx.deadline,
                dial_ctx.cancel,
                dial_ctx.scope,
            )
            .map_err(platform_failure)?;
        tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(cancelled_failure()),
            () = dial_ctx.cancel.cancelled() => return Err(cancelled_failure()),
            res = prepared.emit_initial_udp_noise() => res.map_err(platform_failure)?,
        }
        let (base_sock, lease) = crate::quic_socket::wrap_session_udp_socket(
            prepared,
            dial_ctx.authority.clone(),
            self.socket_quic,
            tracker,
        )
        .map_err(platform_failure)?;
        let morphed = self
            .wrap_morph_client(base_sock)
            .map_err(|e| Failure::io(Phase::Connect, &e))?;
        Ok((morphed, lease))
    }

    async fn dial_hop_socket(
        self: &Arc<Self>,
        next_dest: SocketAddr,
        detour_domain: Option<DomainName>,
        authority: NetworkAuthority,
        tracker: SocketTracker,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let hop_timeout = self
            .platform
            .connect_timeout()
            .unwrap_or(DEFAULT_HOP_CONNECT_TIMEOUT);
        let hop_deadline = Instant::now() + hop_timeout;
        let dial_ctx = UdpDialContext {
            authority: &authority,
            deadline: hop_deadline,
            cancel: &self.stop,
            scope: None,
        };
        let (sock, _hop_lease) = self
            .open_single_udp_socket(next_dest, detour_domain.as_ref(), dial_ctx, &tracker)
            .await
            .map_err(|err| io::Error::other(format!("Nowhere hop dial failed: {err:?}")))?;
        Ok(sock)
    }

    async fn dial_candidate_transport(
        self: &Arc<Self>,
        seed_remote: SocketAddr,
        detour_domain: Option<&DomainName>,
        dial_ctx: UdpDialContext<'_>,
        drivers: &Arc<SessionTasks>,
    ) -> Result<DialedUdpTransport, Failure> {
        let tracker = drivers.socket_tracker();
        let initial_remote = match &self.hopping {
            Some(hop) => sample_hop_destination(seed_remote, hop).unwrap_or(seed_remote),
            None => seed_remote,
        };
        let (initial_sock, initial_lease) = self
            .open_single_udp_socket(initial_remote, detour_domain, dial_ctx, &tracker)
            .await?;

        let Some(hopping) = &self.hopping else {
            return Ok(DialedUdpTransport {
                canonical_remote: initial_remote,
                endpoint_socket: initial_sock,
                initial_lease,
                hopper: None,
            });
        };

        let weak_peer = Arc::downgrade(self);
        let hop_domain = detour_domain.cloned();
        let hop_auth = dial_ctx.authority.clone();
        let dialer: HopDialFn = Arc::new(move |next_dest| {
            let peer_ref = weak_peer.clone();
            let dom = hop_domain.clone();
            let auth = hop_auth.clone();
            let trk = tracker.clone();
            Box::pin(async move {
                let peer = peer_ref.upgrade().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Interrupted, "Nowhere QUIC peer stopped")
                })?;
                peer.dial_hop_socket(next_dest, dom, auth, trk).await
            })
        });
        let (endpoint_socket, hopper) = HoppingController::bind_initial(
            initial_remote,
            initial_remote,
            initial_sock,
            hopping.clone(),
            dialer,
        );
        Ok(DialedUdpTransport {
            canonical_remote: initial_remote,
            endpoint_socket,
            initial_lease,
            hopper: Some(hopper),
        })
    }

    async fn authenticate_stream_zero(
        &self,
        endpoint: &quinn::Endpoint,
        client_cfg: quinn::ClientConfig,
        canonical_remote: SocketAddr,
        hs_deadline: Instant,
        cancel: &CancellationToken,
        lease: &PathLease,
    ) -> Result<(quinn::Connection, ClientTlsSessionGuard), Failure> {
        let sni = effective_client_sni_string(&self.tls_plan, canonical_remote.ip());
        let auth_fut = async {
            let rejected = || Failure::new(Phase::Authentication, Kind::Authentication);
            let conn = endpoint
                .connect_with(client_cfg, canonical_remote, &sni)
                .map_err(|_| rejected())?
                .await
                .map_err(|_| rejected())?;
            let (exporter, _) =
                transport::export_quic_authentication(&conn).map_err(|_| rejected())?;
            let peer_certs = transport::peer_certificates(&conn);
            let tls_guard = self.tls_template.capture(peer_certs.as_deref());
            let frame =
                self.auth_keys
                    .compute_frame(self.role, AuthTransport::Quic, &exporter);
            let (mut writer, mut reader) = conn.open_bi().await.map_err(|_| rejected())?;
            if u64::from(writer.id()) != 0 {
                return Err(rejected());
            }
            writer
                .write_all(frame.as_bytes())
                .await
                .map_err(|_| rejected())?;
            writer.finish().map_err(|_| rejected())?;
            if self.role == AuthRole::Egress {
                let mut reg_byte = [0u8; 1];
                reader
                    .read_exact(&mut reg_byte)
                    .await
                    .map_err(|_| rejected())?;
                if weneed_nowhere_wire::wire::RegistrationResult::decode(reg_byte[0])
                    != Ok(weneed_nowhere_wire::wire::RegistrationResult::Accepted)
                {
                    return Err(rejected());
                }
            }
            let mut extra = [0u8; 1];
            if AsyncReadExt::read(&mut reader, &mut extra)
                .await
                .map_err(|_| rejected())?
                != 0
            {
                return Err(rejected());
            }
            Ok((conn, tls_guard))
        };

        tokio::select! {
            biased;
            () = self.stop.cancelled() => Err(cancelled_failure()),
            () = cancel.cancelled() => Err(cancelled_failure()),
            () = lease.cancelled() => Err(cancelled_failure()),
            () = tokio::time::sleep_until(hs_deadline.into()) => {
                Err(Failure::new(Phase::Authentication, Kind::Deadline))
            }
            res = auth_fut => res,
        }
    }

    async fn handshake_with_ech(
        &self,
        endpoint: &quinn::Endpoint,
        canonical_remote: SocketAddr,
        hs_deadline: Instant,
        cancel: &CancellationToken,
        lease: &PathLease,
    ) -> Result<(quinn::Connection, ClientTlsSessionGuard), Failure> {
        let Some(ech) = &self.ech else {
            let cfg = self.build_quinn_client_config(&self.base_tls)?;
            return self
                .authenticate_stream_zero(
                    endpoint,
                    cfg,
                    canonical_remote,
                    hs_deadline,
                    cancel,
                    lease,
                )
                .await;
        };

        let attempt1 = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled_failure()),
            res = ech.resolve_async(&self.base_tls, hs_deadline) => {
                res.map_err(|err| Failure::tls(Phase::Authentication, &err))?
            }
        };
        let cfg1 = self.build_quinn_client_config(&attempt1.config)?;
        match self
            .authenticate_stream_zero(endpoint, cfg1, canonical_remote, hs_deadline, cancel, lease)
            .await
        {
            Ok(ready) => {
                attempt1.mark_authenticated();
                Ok(ready)
            }
            Err(err1) => {
                if !cancel.is_cancelled()
                    && Instant::now() < hs_deadline
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let attempt2 = match ech.build_retry_attempt(
                        &self.base_tls,
                        &retry_bytes,
                        hs_deadline,
                    ) {
                        Ok(next) => next,
                        Err(e) => {
                            attempt1.mark_failed();
                            return Err(Failure::tls(Phase::Authentication, &e));
                        }
                    };
                    let cfg2 = self.build_quinn_client_config(&attempt2.config)?;
                    match self
                        .authenticate_stream_zero(
                            endpoint,
                            cfg2,
                            canonical_remote,
                            hs_deadline,
                            cancel,
                            lease,
                        )
                        .await
                    {
                        Ok(ready) => {
                            attempt2.mark_authenticated();
                            Ok(ready)
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            Err(err2)
                        }
                    }
                } else {
                    attempt1.mark_failed();
                    Err(err1)
                }
            }
        }
    }

    async fn cleanup_loser(
        resources: &Arc<SessionResources>,
        endpoint: quinn::Endpoint,
        conn: Option<quinn::Connection>,
        hopper: Option<Arc<HoppingController>>,
        drivers: Option<Arc<SessionTasks>>,
    ) {
        if let Some(c) = conn {
            c.close(0u32.into(), b"");
        }
        endpoint.close(0u32.into(), b"");
        if let Some(h) = &hopper {
            h.mark_closed();
            resources.unregister_race_hopper(h);
        }
        if let Some(drv) = &drivers {
            resources
                .finish_race_drivers(drv, Instant::now() + STOP_BUDGET)
                .await;
        }
    }

    async fn establish_single_candidate(
        self: &Arc<Self>,
        target_remote: SocketAddr,
        detour_domain: Option<&DomainName>,
        dial_ctx: UdpDialContext<'_>,
        drivers: Arc<SessionTasks>,
        resources: &Arc<SessionResources>,
    ) -> Result<(EstablishedWinner, Option<ResolverScope>), Failure> {
        resources
            .claim_window_handoff(&self.memory, self.cost)
            .await?;
        let memory_guard = self
            .memory
            .admit(
                self.cost,
                "nowhere",
                "client",
                self.platform.outbound_tag(),
            )
            .ok_or_else(|| platform_failure(PlatformNetworkError::QuicMemoryLimit))?;
        let dialed = self
            .dial_candidate_transport(target_remote, detour_domain, dial_ctx, &drivers)
            .await?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            self.endpoint_cfg.clone(),
            None,
            dialed.endpoint_socket,
            drivers,
        )
        .map_err(|e| Failure::io(Phase::Connect, &e))?;
        let hs_deadline = weneed_stream_transport::deadline::constrain_deadline(
            dial_ctx.deadline,
            Instant::now(),
            self.handshake_timeout,
        );
        match self
            .handshake_with_ech(
                &endpoint,
                dialed.canonical_remote,
                hs_deadline,
                dial_ctx.cancel,
                &dialed.initial_lease,
            )
            .await
        {
            Ok((conn, tls_guard)) => Ok((
                EstablishedWinner {
                    endpoint,
                    conn,
                    tls_guard,
                    initial_lease: dialed.initial_lease,
                    hopper: dialed.hopper,
                    drivers: None,
                    memory_guard,
                },
                dial_ctx.scope,
            )),
            Err(err) => {
                endpoint.close(0u32.into(), b"");
                if let Some(h) = &dialed.hopper {
                    h.mark_closed();
                }
                Err(err)
            }
        }
    }

    async fn establish_winner(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<ResolverScope>,
        drivers: Arc<SessionTasks>,
        resources: &Arc<SessionResources>,
    ) -> Result<(EstablishedWinner, Option<ResolverScope>), Failure> {
        let resolved = crate::plain_tcp::resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            scope,
        )
        .await?;
        let authority = self.platform.network_authority().clone();
        let detour_domain = resolved.detour_domain();
        let effective_scope = resolved.scope();
        let candidates: Vec<SocketAddr> = match &resolved {
            ResolvedServerTarget::Socket { candidates, .. } if !candidates.is_empty() => {
                candidates.to_vec()
            }
            _ => vec![resolved.pool_or_peer_socket_addr()],
        };

        if candidates.len() <= 1 {
            let Some(&target_remote) = candidates.first() else {
                return Err(Failure::new(
                    Phase::Connect,
                    Kind::Io(io::ErrorKind::HostUnreachable),
                ));
            };
            return self
                .establish_single_candidate(
                    target_remote,
                    detour_domain.as_ref(),
                    UdpDialContext {
                        authority: &authority,
                        deadline,
                        cancel,
                        scope: effective_scope,
                    },
                    drivers,
                    resources,
                )
                .await;
        }

        let race_outcome = race_quic_candidates(
            candidates,
            QuicHappyEyeballsPolicy::default(),
            deadline,
            cancel,
            &self.stop,
            |cand_remote, attempt_cancel, is_staggered| {
                let auth_ref = &authority;
                let detour_ref = detour_domain.as_ref();
                async move {
                    let memory_guard = if is_staggered {
                        self.memory.try_reserve(self.cost).ok_or_else(|| {
                            platform_failure(PlatformNetworkError::QuicMemoryLimit)
                        })?
                    } else {
                        tokio::select! {
                            biased;
                            () = self.stop.cancelled() => return Err(cancelled_failure()),
                            () = attempt_cancel.cancelled() => return Err(cancelled_failure()),
                            res = resources.claim_window_handoff(&self.memory, self.cost) => res?,
                        }
                        self.memory
                            .admit(
                                self.cost,
                                "nowhere",
                                "client",
                                self.platform.outbound_tag(),
                            )
                            .ok_or_else(|| {
                                platform_failure(PlatformNetworkError::QuicMemoryLimit)
                            })?
                    };
                    let attempt_drivers = resources.spawn_race_drivers();
                    let dialed = match self
                        .dial_candidate_transport(
                            cand_remote,
                            detour_ref,
                            UdpDialContext {
                                authority: auth_ref,
                                deadline,
                                cancel: &attempt_cancel,
                                scope: effective_scope,
                            },
                            &attempt_drivers,
                        )
                        .await
                    {
                        Ok(d) => d,
                        Err(err) => {
                            resources
                                .finish_race_drivers(
                                    &attempt_drivers,
                                    Instant::now() + STOP_BUDGET,
                                )
                                .await;
                            return Err(err);
                        }
                    };
                    if let Some(ref h) = dialed.hopper {
                        resources.register_race_hopper(h);
                    }
                    let runtime: Arc<dyn quinn::Runtime> = attempt_drivers.clone();
                    let endpoint = match quinn::Endpoint::new_with_abstract_socket(
                        self.endpoint_cfg.clone(),
                        None,
                        dialed.endpoint_socket,
                        runtime,
                    ) {
                        Ok(ep) => ep,
                        Err(e) => {
                            if let Some(ref h) = dialed.hopper {
                                h.mark_closed();
                                resources.unregister_race_hopper(h);
                            }
                            resources
                                .finish_race_drivers(
                                    &attempt_drivers,
                                    Instant::now() + STOP_BUDGET,
                                )
                                .await;
                            return Err(Failure::io(Phase::Connect, &e));
                        }
                    };
                    let hs_deadline = weneed_stream_transport::deadline::constrain_deadline(
                        deadline,
                        Instant::now(),
                        self.handshake_timeout,
                    );
                    match self
                        .handshake_with_ech(
                            &endpoint,
                            dialed.canonical_remote,
                            hs_deadline,
                            &attempt_cancel,
                            &dialed.initial_lease,
                        )
                        .await
                    {
                        Ok((conn, tls_guard)) => Ok(EstablishedWinner {
                            endpoint,
                            conn,
                            tls_guard,
                            initial_lease: dialed.initial_lease,
                            hopper: dialed.hopper,
                            drivers: Some(attempt_drivers),
                            memory_guard,
                        }),
                        Err(err) => {
                            Self::cleanup_loser(
                                resources,
                                endpoint,
                                None,
                                dialed.hopper,
                                Some(attempt_drivers),
                            )
                            .await;
                            Err(err)
                        }
                    }
                }
            },
            classify_race_error,
            |extra: EstablishedWinner| async move {
                Self::cleanup_loser(
                    resources,
                    extra.endpoint,
                    Some(extra.conn),
                    extra.hopper,
                    extra.drivers,
                )
                .await;
                drop(extra.memory_guard);
            },
        )
        .await;

        let winner = match race_outcome {
            Ok(w) => w,
            Err(QuicRaceError::Cancelled) => return Err(cancelled_failure()),
            Err(QuicRaceError::Deadline) => {
                return Err(Failure::new(Phase::Connect, Kind::Deadline));
            }
            Err(QuicRaceError::NoCandidates) => {
                return Err(Failure::new(
                    Phase::Connect,
                    Kind::Io(io::ErrorKind::HostUnreachable),
                ));
            }
            Err(QuicRaceError::Attempt(err)) => return Err(err),
        };
        Ok((winner, effective_scope))
    }

    pub(super) async fn establish(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<ResolverScope>,
        drivers: Arc<SessionTasks>,
        resources: Arc<SessionResources>,
    ) -> Result<(Arc<Session>, SessionIo), Failure> {
        let start_gen = self.tls_template.capture(None);
        let (winner, effective_scope) = self
            .establish_winner(deadline, cancel, scope, drivers, &resources)
            .await?;
        if start_gen.is_stale() || winner.tls_guard.is_stale() {
            Self::cleanup_loser(
                &resources,
                winner.endpoint,
                Some(winner.conn),
                winner.hopper,
                winner.drivers,
            )
            .await;
            return Err(cancelled_failure());
        }

        if let Err(err) = self.platform.network_authority().with_establishment_admission(
            Some(&winner.initial_lease),
            effective_scope,
            || (),
        ) {
            Self::cleanup_loser(
                &resources,
                winner.endpoint,
                Some(winner.conn),
                winner.hopper,
                winner.drivers,
            )
            .await;
            return Err(platform_failure(PlatformNetworkError::NetworkAdmission(
                err,
            )));
        }

        resources.install_window(&self.memory, self.cost, winner.memory_guard)?;
        if let Some(hopper) = winner.hopper {
            resources.unregister_race_hopper(&hopper);
            resources.install_hopper(hopper)?;
        }
        if let Some(ref drv) = winner.drivers {
            resources.unregister_race_drivers(drv);
        }

        let release = CancellationToken::new();
        #[cfg(feature = "udp-relay")]
        let routes = (self.udp_queue_bytes > 0).then(|| {
            let table = Table::new(
                self.udp_queue_bytes,
                true,
                self.morph.is_some(),
                self.initial_packet_size_bytes,
            );
            let incoming = Arc::clone(&table);
            let recv_conn = winner.conn.clone();
            resources.auxiliary().spawn(async move {
                incoming.receive(&recv_conn).await;
            });
            table
        });

        let session = Session::new(
            winner.conn.clone(),
            winner.initial_lease.clone(),
            effective_scope,
            winner.tls_guard,
            SessionLifetime {
                release: release.clone(),
                tasks: Arc::clone(resources.auxiliary()),
                keep_alive: self.connection_liveness(&winner.conn),
            },
            #[cfg(feature = "udp-relay")]
            routes,
        );
        #[cfg(all(test, feature = "udp-relay"))]
        if let Some(observer) = self
            .endpoint_observer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            assert!(observer.send(winner.endpoint.clone()).is_ok(), "endpoint observer dropped");
        }
        let io = SessionIo {
            endpoint: winner.endpoint,
            conn: winner.conn,
            code: 0,
            released: release,
            lease: winner.initial_lease,
            resources,
            drivers: winner.drivers,
        };
        Ok((session, io))
    }
}
