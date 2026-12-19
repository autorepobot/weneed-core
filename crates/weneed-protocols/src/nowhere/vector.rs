// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nowhere (`NW3`) Vector outbound runtime supporting `carrier = "tls"` (with or
//! without Morph stream masking) and `carrier = "quic"`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use weneed_config_adapter::{
    DirectDialSources, NativeNowhereOutboundPlan, NowhereCarrier, OutboundHandlerPlan,
    SendThroughAddressPlan,
};
use weneed_nowhere_wire::auth::{
    AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LEN, SharedKey,
};
use weneed_nowhere_wire::morph::{
    MorphCipher, MorphGrade, MorphKeys, MorphPreludePolicy, MorphSequence,
    generate_tcp_client_header,
};
use weneed_platform_net::anti_dpi::{AntiDpiTcpConfig, AntiDpiTcpStream};
use weneed_platform_net::connection_budget::ConnectionPermit;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;
use zeroize::Zeroizing;

use super::address::{
    encode_tcp_request, expect_setup_ready, map_morph_cipher, map_morph_grade, map_morph_prelude,
};
use super::morph_tcp::MorphTcpStream;
use super::stream;
use crate::server_resolution::{ResolvedServerTarget, ServerEndpointResolver};
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{MultiTargetUdpPair, UdpConnection, UdpDispatchError};
use crate::vless_raw_io::EstablishmentAdmission;
use crate::vless_raw_native::{
    PhysicalServer, PreparedTlsClient, RawEndpointPrepareContext, TlsHandshakeContext,
    VlessRawPrepareError as PrepareError,
};
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure as Failure,
    VlessRawFailureKind as Kind, VlessRawPhase as Phase, VlessRawSecurity, record_protocol_failure,
};
use crate::{
    PathLease, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, ResolverScope,
};

/// Prepared `protocol = "nowhere"` Vector outbound client.
pub struct Vector {
    carrier: VectorCarrier,
    counters: Arc<RawCounters>,
    tcp_relay: bool,
    #[cfg(feature = "udp-relay")]
    udp_relay: bool,
}

enum VectorCarrier {
    Tls(Box<TlsVectorCarrier>),
    #[cfg(feature = "quic")]
    Quic(Arc<super::quic::Client>),
}

#[derive(Clone)]
struct TlsMorphPlan {
    grade: MorphGrade,
    cipher: MorphCipher,
    prelude: MorphPreludePolicy,
    keys: MorphKeys,
    sequence: Arc<MorphSequence>,
}

pub(in crate::nowhere) struct TlsVectorCarrier {
    server: PhysicalServer,
    platform: PlatformNetwork,
    legacy_source: Option<IpAddr>,
    sources: DirectDialSources,
    tls: PreparedTlsClient,
    handshake_timeout: Duration,
    auth_keys: AuthKeys,
    morph: Option<TlsMorphPlan>,
    egress_keepalive: bool,
}

pub(in crate::nowhere) struct EstablishedTlsEgress {
    pub stream: crate::raw_tls_async::RawTlsAsyncStream<ClientSocketLayer>,
    pub lease: PathLease,
    pub permit: Option<ConnectionPermit>,
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
}

#[derive(Clone, Copy)]
pub(super) enum AttemptKind<'a> {
    Tcp(&'a Destination),
    #[cfg(feature = "udp-relay")]
    Udp,
}

pub(super) struct Attempt<'a> {
    pub kind: AttemptKind<'a>,
    pub facts: &'a Arc<RawSessionFacts>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    pub scope: Option<ResolverScope>,
}

pub(super) enum Open {
    Tcp(Box<RawUploadReady>),
    #[cfg(feature = "udp-relay")]
    Udp(MultiTargetUdpPair, PathLease),
}

pub(in crate::nowhere) enum ClientSocketLayer {
    Plain(TcpStream),
    Tfo(Box<weneed_platform_net::DeferredTfoTcpStream>),
    AntiDpi(AntiDpiTcpStream),
    Morph(Box<MorphTcpStream<TcpStream>>),
    MorphTfo(Box<MorphTcpStream<weneed_platform_net::DeferredTfoTcpStream>>),
    MorphAntiDpi(Box<MorphTcpStream<AntiDpiTcpStream>>),
}

impl AsyncRead for ClientSocketLayer {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tfo(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
            Self::AntiDpi(io) => Pin::new(io).poll_read(cx, buf),
            Self::Morph(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
            Self::MorphTfo(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
            Self::MorphAntiDpi(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientSocketLayer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tfo(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
            Self::AntiDpi(io) => Pin::new(io).poll_write(cx, buf),
            Self::Morph(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
            Self::MorphTfo(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
            Self::MorphAntiDpi(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_flush(cx),
            Self::Tfo(io) => Pin::new(io.as_mut()).poll_flush(cx),
            Self::AntiDpi(io) => Pin::new(io).poll_flush(cx),
            Self::Morph(io) => Pin::new(io.as_mut()).poll_flush(cx),
            Self::MorphTfo(io) => Pin::new(io.as_mut()).poll_flush(cx),
            Self::MorphAntiDpi(io) => Pin::new(io.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tfo(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
            Self::AntiDpi(io) => Pin::new(io).poll_shutdown(cx),
            Self::Morph(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
            Self::MorphTfo(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
            Self::MorphAntiDpi(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Clone)]
struct TlsFlowLifetimeGuard {
    _permit: Arc<Option<ConnectionPermit>>,
    _active: Arc<LiveGuard>,
    _lease: PathLease,
}

impl Vector {
    #[cfg(feature = "quic")]
    /// Registers the QUIC session pool with the generation's [`weneed_quic_transport::runtime::SessionOwners`].
    ///
    /// # Errors
    /// Returns [`PrepareError`] if the pool was already registered or shutdown began.
    pub fn register_pool(
        &self,
        owners: &mut weneed_quic_transport::runtime::SessionOwners,
    ) -> Result<(), PrepareError> {
        if let VectorCarrier::Quic(client) = &self.carrier {
            client.register(owners)?;
        }
        Ok(())
    }

    /// Prepares a Nowhere Vector outbound from a validated [`OutboundHandlerPlan`] and [`NativeNowhereOutboundPlan`].
    ///
    /// # Errors
    /// Returns [`PrepareError`] if socket purpose coverage, TLS configuration, CSPRNG initialization,
    /// or carrier feature availability fails.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        plan: &NativeNowhereOutboundPlan,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, PrepareError> {
        let shared_key = SharedKey::from_ascii_bytes(plan.key_bytes())
            .map_err(|_| PrepareError::Configuration("invalid Nowhere SharedKey"))?;
        let auth_keys = AuthKeys::derive(&shared_key);
        let morph_keys = MorphKeys::derive(&shared_key);

        let carrier = match plan.carrier() {
            NowhereCarrier::Tls => VectorCarrier::Tls(Box::new(TlsVectorCarrier::prepare(
                outbound,
                plan,
                &ctx,
                auth_keys,
                morph_keys,
            )?)),
            #[cfg(feature = "quic")]
            NowhereCarrier::Quic => VectorCarrier::Quic(super::quic::Client::prepare(
                outbound,
                plan,
                &ctx,
                auth_keys,
                morph_keys,
            )?),
            #[cfg(not(feature = "quic"))]
            NowhereCarrier::Quic => {
                return Err(PrepareError::Unsupported(
                    "Nowhere QUIC carrier requires feature quic",
                ));
            }
        };

        Ok(Self {
            carrier,
            counters: ctx.counters,
            tcp_relay: plan.tcp_relay(),
            #[cfg(feature = "udp-relay")]
            udp_relay: plan.udp_relay(),
        })
    }

    async fn setup(&self, attempt: Attempt<'_>) -> Result<Open, Failure> {
        let _attempt_guard = LiveGuard::new(&self.counters.attempts);
        let facts = attempt.facts;
        facts.update(|state| state.security = Some(VlessRawSecurity::Tls));
        let setup_fut = async {
            let allowed = match attempt.kind {
                AttemptKind::Tcp(_) => self.tcp_relay,
                #[cfg(feature = "udp-relay")]
                AttemptKind::Udp => self.udp_relay,
            };
            if !allowed {
                return Err(Failure::new(Phase::Connect, Kind::RelayDisabled));
            }
            match &self.carrier {
                VectorCarrier::Tls(tls) => tls.open(&attempt, &self.counters).await,
                #[cfg(feature = "quic")]
                VectorCarrier::Quic(client) => client.open(&attempt).await,
            }
        };
        tokio::select! {
            biased;
            () = attempt.cancel.cancelled() => Err(Failure::new(Phase::Connect, Kind::Cancelled)),
            () = tokio::time::sleep_until(attempt.deadline.into()) => Err(Failure::new(Phase::Connect, Kind::Deadline)),
            result = setup_fut => result,
        }
        .map_err(|error| record_protocol_failure(facts, error, "nowhere"))
    }

    /// Opens an outbound TCP stream through the configured Nowhere Portal.
    ///
    /// # Errors
    /// Returns [`Failure`] on transport, TLS/AuthFrame authentication, deadline, cancellation,
    /// or Portal `SetupResult` rejection.
    pub async fn connect(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        scope: Option<ResolverScope>,
    ) -> Result<RawUploadReady, Failure> {
        let attempt = Attempt {
            kind: AttemptKind::Tcp(target),
            facts: &facts,
            deadline,
            cancel,
            scope,
        };
        match self.setup(attempt).await? {
            Open::Tcp(stream) => Ok(*stream),
            #[cfg(feature = "udp-relay")]
            Open::Udp(..) => Err(Failure::new(Phase::ResponseHeader, Kind::Internal)),
        }
    }

    /// Opens an outbound UDP association (`UoT` over TLS or `DATAGRAM` over QUIC) through Portal.
    ///
    /// # Errors
    /// Returns [`UdpDispatchError`] on transport, authentication, capacity, or setup failure.
    #[cfg(feature = "udp-relay")]
    pub async fn associate(
        &self,
        target: &Destination,
        multi: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let facts = Arc::new(RawSessionFacts::new());
        let attempt = Attempt {
            kind: AttemptKind::Udp,
            facts: &facts,
            deadline,
            cancel,
            scope,
        };
        match self
            .setup(attempt)
            .await
            .map_err(UdpDispatchError::from_carrier_failure)?
        {
            Open::Tcp(_) => Err(UdpDispatchError::Wire),
            Open::Udp(pair, lease) => {
                Ok(super::datagrams::association(pair, target, Some(lease), multi))
            }
        }
    }

    #[cfg(all(test, feature = "quic", feature = "udp-relay"))]
    pub(in crate::nowhere) async fn active_quic_connection_stats(
        &self,
    ) -> Option<quinn::ConnectionStats> {
        match &self.carrier {
            VectorCarrier::Tls(_) => None,
            VectorCarrier::Quic(client) => client.active_connection_stats().await,
        }
    }
}

impl TlsVectorCarrier {
    fn prepare(
        outbound: &OutboundHandlerPlan,
        plan: &NativeNowhereOutboundPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        auth_keys: AuthKeys,
        morph_keys: MorphKeys,
    ) -> Result<Self, PrepareError> {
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
            .validate_coverage(&[PlatformNetworkPurpose::NowhereTcp])
            .map_err(PrepareError::Platform)?;

        let tls = PreparedTlsClient::prepare(plan.tls())?.with_require_tls13(true);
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

        let morph_cfg = plan.morph();
        let morph = if morph_cfg.enabled {
            let sequence = MorphSequence::new_random()
                .map_err(|_| PrepareError::Configuration("Morph CSPRNG initialization failed"))?;
            Some(TlsMorphPlan {
                grade: map_morph_grade(morph_cfg.grade),
                cipher: map_morph_cipher(morph_cfg.cipher),
                prelude: map_morph_prelude(morph_cfg.prelude),
                keys: morph_keys,
                sequence: Arc::new(sequence),
            })
        } else {
            None
        };

        Ok(Self {
            server,
            platform: ctx.platform.clone(),
            legacy_source,
            sources: plan.dial_sources(),
            tls,
            handshake_timeout: plan.handshake_timeout(),
            auth_keys,
            morph,
            egress_keepalive: false,
        })
    }

    pub(in crate::nowhere) fn prepare_for_egress(
        outbound: &OutboundHandlerPlan,
        plan: &NativeNowhereOutboundPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        auth_keys: AuthKeys,
        morph_keys: MorphKeys,
    ) -> Result<Self, PrepareError> {
        let mut carrier = Self::prepare(outbound, plan, ctx, auth_keys, morph_keys)?;
        carrier.egress_keepalive = true;
        Ok(carrier)
    }

    #[must_use]
    pub(in crate::nowhere) const fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    fn source_for(&self, remote: SocketAddr) -> Option<IpAddr> {
        self.legacy_source
            .or_else(|| self.sources.for_address(remote.ip()))
    }

    fn wrap_platform_socket(
        &self,
        socket: weneed_platform_net::PlatformTcpStream,
        anti_dpi: Option<AntiDpiTcpConfig>,
    ) -> Result<ClientSocketLayer, Failure> {
        if self.egress_keepalive
            && let weneed_platform_net::PlatformTcpStream::Connected(ref tcp) = socket
        {
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(15))
                .with_interval(Duration::from_secs(15));
            if socket2::SockRef::from(tcp)
                .set_tcp_keepalive(&keepalive)
                .is_err()
            {
                // Best-effort kernel TCP keepalive on platforms restricting socket option tuning.
            }
        }
        if let Some(morph) = &self.morph {
            let (header, nonce, _id, _counter) =
                generate_tcp_client_header(morph.prelude, &morph.sequence, &morph.keys)
                    .map_err(|_| Failure::new(Phase::Authentication, Kind::Internal))?;
            return Ok(match socket {
                weneed_platform_net::PlatformTcpStream::Connected(tcp) => {
                    if let Some(cfg) = anti_dpi {
                        let inner = AntiDpiTcpStream::new(tcp, cfg);
                        ClientSocketLayer::MorphAntiDpi(Box::new(MorphTcpStream::new_client(
                            inner,
                            morph.grade,
                            morph.cipher,
                            &morph.keys,
                            &header,
                            &nonce,
                        )))
                    } else {
                        ClientSocketLayer::Morph(Box::new(MorphTcpStream::new_client(
                            tcp,
                            morph.grade,
                            morph.cipher,
                            &morph.keys,
                            &header,
                            &nonce,
                        )))
                    }
                }
                weneed_platform_net::PlatformTcpStream::DeferredTfo(tfo) => {
                    ClientSocketLayer::MorphTfo(Box::new(MorphTcpStream::new_client(
                        *tfo,
                        morph.grade,
                        morph.cipher,
                        &morph.keys,
                        &header,
                        &nonce,
                    )))
                }
            });
        }

        Ok(match socket {
            weneed_platform_net::PlatformTcpStream::Connected(tcp) => {
                if let Some(cfg) = anti_dpi {
                    ClientSocketLayer::AntiDpi(AntiDpiTcpStream::new(tcp, cfg))
                } else {
                    ClientSocketLayer::Plain(tcp)
                }
            }
            weneed_platform_net::PlatformTcpStream::DeferredTfo(tfo) => ClientSocketLayer::Tfo(tfo),
        })
    }

    async fn dial_and_handshake_once(
        &self,
        config: &Arc<rustls::ClientConfig>,
        resolved: &ResolvedServerTarget,
        attempt: &Attempt<'_>,
        counters: &RawCounters,
    ) -> Result<
        (
            crate::raw_tls_async::RawTlsAsyncStream<ClientSocketLayer>,
            PathLease,
            Option<ConnectionPermit>,
            SocketAddr,
            SocketAddr,
        ),
        Failure,
    > {
        let fallback_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let anti_dpi = self.platform.effective_tcp_anti_dpi(false, None, None);
        let (layered, lease, permit, local_addr, peer_addr) = match resolved {
            ResolvedServerTarget::Socket { candidates, .. } => {
                let pairs: Vec<(SocketAddr, Option<IpAddr>)> = candidates
                    .iter()
                    .map(|&addr| (addr, self.source_for(addr)))
                    .collect();
                let (socket, lease, permit) =
                    crate::plain_tcp::connect_plain_tcp_platform_candidates(
                        &self.platform,
                        PlatformNetworkPurpose::NowhereTcp,
                        &pairs,
                        attempt.deadline,
                        resolved.scope(),
                        attempt.cancel,
                        attempt.facts,
                        anti_dpi.is_some(),
                    )
                    .await?;
                let (local_addr, peer_addr) = match &socket {
                    weneed_platform_net::PlatformTcpStream::Connected(tcp) => (
                        tcp.local_addr().unwrap_or(fallback_addr),
                        tcp.peer_addr().unwrap_or(fallback_addr),
                    ),
                    weneed_platform_net::PlatformTcpStream::DeferredTfo(_) => (
                        fallback_addr,
                        candidates.first().copied().unwrap_or(fallback_addr),
                    ),
                };
                (
                    self.wrap_platform_socket(socket, anti_dpi)?,
                    lease,
                    permit,
                    local_addr,
                    peer_addr,
                )
            }
            ResolvedServerTarget::DetourDomain { domain, port, .. } => {
                let dest = Destination::new(
                    weneed_routing_core::Network::Tcp,
                    weneed_routing_core::Host::Domain(domain.clone()),
                    *port,
                );
                let (tcp, lease, permit, _member) = crate::plain_tcp::connect_detour_plain_tcp(
                    &self.platform,
                    dest,
                    attempt.deadline,
                    resolved.scope(),
                    attempt.cancel,
                    attempt.facts,
                )
                .await?;
                let local_addr = tcp.local_addr().unwrap_or(fallback_addr);
                let peer_addr = tcp.peer_addr().unwrap_or(fallback_addr);
                let wrapped = self.wrap_platform_socket(
                    weneed_platform_net::PlatformTcpStream::Connected(tcp),
                    None,
                )?;
                (wrapped, lease, permit, local_addr, peer_addr)
            }
        };

        let hs_deadline = weneed_stream_transport::deadline::constrain_deadline(
            attempt.deadline,
            Instant::now(),
            self.handshake_timeout,
        );
        let hs_ctx = TlsHandshakeContext {
            deadline: hs_deadline,
            cancel: attempt.cancel,
            facts: attempt.facts,
            counters,
        };
        let tls_stream = self
            .tls
            .handshake_tls_io(config, layered, hs_ctx, Some(&lease))
            .await?;
        self.platform
            .network_authority()
            .publish_candidate(&lease)
            .map_err(|err| {
                Failure::new(
                    Phase::Authentication,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(err)),
                )
            })?;
        Ok((tls_stream, lease, permit, local_addr, peer_addr))
    }

    async fn open(&self, attempt: &Attempt<'_>, counters: &RawCounters) -> Result<Open, Failure> {
        let request_bytes = match attempt.kind {
            AttemptKind::Tcp(target) => {
                encode_tcp_request(target).map_err(|e| Failure::io(Phase::RequestHeader, &e))?
            }
            #[cfg(feature = "udp-relay")]
            AttemptKind::Udp => super::address::encode_udp_request(),
        };

        let resolved = crate::plain_tcp::resolve_server_target(
            &self.server,
            &self.platform,
            attempt.deadline,
            attempt.cancel,
            attempt.scope,
        )
        .await?;

        let (mut tls_stream, lease, permit, _local_addr, _peer_addr) = self
            .tls
            .with_ech_retry(attempt.deadline, attempt.cancel, |config| {
                let target_ref = &resolved;
                async move {
                    self.dial_and_handshake_once(&config, target_ref, attempt, counters)
                        .await
                }
            })
            .await?;

        if tls_stream.negotiated_alpn() != Some(&b"nw3"[..])
            || tls_stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        {
            return Err(Failure::new(Phase::Authentication, Kind::ProtocolVersion));
        }

        let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
        tls_stream
            .inner_ref()
            .export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
            .map_err(|e| Failure::io(Phase::Authentication, &e))?;
        let auth_frame =
            self.auth_keys
                .compute_frame(AuthRole::Vector, AuthTransport::Tls, &exporter);

        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            resolved.scope(),
            Some(lease.clone()),
            true,
        );

        let mut prelude_and_req =
            Vec::with_capacity(auth_frame.as_bytes().len() + request_bytes.len());
        prelude_and_req.extend_from_slice(auth_frame.as_bytes());
        prelude_and_req.extend_from_slice(&request_bytes);

        tls_stream
            .write_all(&prelude_and_req)
            .await
            .map_err(|e| Failure::io(Phase::RequestHeader, &e))?;
        tls_stream
            .flush()
            .await
            .map_err(|e| Failure::io(Phase::RequestHeader, &e))?;
        expect_setup_ready(&mut tls_stream)
            .await
            .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
        admission.commit().map_err(|err| {
            Failure::new(
                Phase::ResponseHeader,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(err)),
            )
        })?;

        let guard = TlsFlowLifetimeGuard {
            _permit: Arc::new(permit),
            _active: Arc::new(LiveGuard::new(&counters.io)),
            _lease: lease.clone(),
        };
        let (read, write) = tokio::io::split(tls_stream);
        Ok(match attempt.kind {
            AttemptKind::Tcp(_) => Open::Tcp(Box::new(stream::ready(
                read,
                write,
                Some(lease.id()),
                NowhereCarrier::Tls,
                guard,
            ))),
            #[cfg(feature = "udp-relay")]
            AttemptKind::Udp => Open::Udp(
                (
                    Box::new(super::uot_io::ClientUotReader::new(read, guard.clone())),
                    Box::new(super::uot_io::ClientUotWriter::new(write, guard)),
                ),
                lease,
            ),
        })
    }

    pub(in crate::nowhere) async fn dial_egress_registration(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        counters: &RawCounters,
    ) -> Result<
        (
            weneed_nowhere_wire::wire::RegistrationResult,
            Option<EstablishedTlsEgress>,
        ),
        Failure,
    > {
        use weneed_nowhere_wire::wire::RegistrationResult;

        let dummy_target = Destination::new(
            weneed_routing_core::Network::Tcp,
            weneed_routing_core::Host::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            1,
        );
        let attempt = Attempt {
            kind: AttemptKind::Tcp(&dummy_target),
            facts,
            deadline,
            cancel,
            scope: None,
        };
        let resolved = crate::plain_tcp::resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            None,
        )
        .await?;
        let (mut tls_stream, lease, permit, local_addr, peer_addr) = self
            .tls
            .with_ech_retry(deadline, cancel, |config| {
                let target_ref = &resolved;
                let attempt_ref = &attempt;
                async move {
                    self.dial_and_handshake_once(&config, target_ref, attempt_ref, counters)
                        .await
                }
            })
            .await?;

        if tls_stream.negotiated_alpn() != Some(&b"nw3"[..])
            || tls_stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        {
            return Err(Failure::new(Phase::Authentication, Kind::ProtocolVersion));
        }

        let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
        tls_stream
            .inner_ref()
            .export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
            .map_err(|e| Failure::io(Phase::Authentication, &e))?;
        let auth_frame =
            self.auth_keys
                .compute_frame(AuthRole::Egress, AuthTransport::Tls, &exporter);

        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            resolved.scope(),
            Some(lease.clone()),
            true,
        );

        let reg_deadline = weneed_stream_transport::deadline::constrain_deadline(
            deadline,
            Instant::now(),
            self.handshake_timeout,
        );
        let reg_fut = async {
            tls_stream
                .write_all(auth_frame.as_bytes())
                .await
                .map_err(|e| Failure::io(Phase::Authentication, &e))?;
            tls_stream
                .flush()
                .await
                .map_err(|e| Failure::io(Phase::Authentication, &e))?;
            let raw_res = tls_stream
                .read_u8()
                .await
                .map_err(|e| Failure::io(Phase::Authentication, &e))?;
            RegistrationResult::decode(raw_res)
                .map_err(|e| Failure::io(Phase::Authentication, &super::address::wire_error_to_io(e)))
        };
        let reg_result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(Failure::new(Phase::Authentication, Kind::Cancelled));
            }
            () = tokio::time::sleep_until(reg_deadline.into()) => {
                return Err(Failure::new(Phase::Authentication, Kind::Deadline));
            }
            res = reg_fut => res?,
        };

        admission.commit().map_err(|err| {
            Failure::new(
                Phase::Authentication,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(err)),
            )
        })?;

        match reg_result {
            RegistrationResult::Busy => {
                if tls_stream.shutdown().await.is_err() {
                    // Best-effort close_notify after BUSY.
                }
                Ok((RegistrationResult::Busy, None))
            }
            RegistrationResult::Accepted => Ok((
                RegistrationResult::Accepted,
                Some(EstablishedTlsEgress {
                    stream: tls_stream,
                    lease,
                    permit,
                    local_addr,
                    peer_addr,
                }),
            )),
        }
    }
}
