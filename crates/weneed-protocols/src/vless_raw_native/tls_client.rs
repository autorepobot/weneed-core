// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rustls::ProtocolVersion::{TLSv1_2, TLSv1_3};
use rustls::pki_types::ServerName;
use weneed_config_adapter::TlsVersions::{Tls12, Tls12And13, Tls13};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use crate::network_causal::NetworkOwnerKind;
use crate::raw_tls_async::RawTlsAsyncStream;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

#[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
use crate::dial_detour::PlatformNetworkDetourExt as _;
#[cfg(feature = "transport-mkcp")]
use super::helpers::{
    MkcpDialParams, MkcpDialSources, PreparedMkcpAttempt, mkcp_ordered_candidates,
    prepare_mkcp_direct_candidate,
};
#[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
use super::helpers::prepare_mkcp_detour_destination;
use super::types::VlessRawPrepareError;

/// Shared deadline, cancellation, and observation state for a client TLS handshake.
#[derive(Clone, Copy)]
pub struct TlsHandshakeContext<'a> {
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    pub facts: &'a Arc<RawSessionFacts>,
    pub counters: &'a RawCounters,
}

#[cfg(feature = "transport-mkcp")]
struct MkcpTlsAttemptEnv<'a> {
    config: &'a Arc<rustls::ClientConfig>,
    platform: &'a PlatformNetwork,
    options: &'a crate::mkcp::Options,
    owner: &'a crate::mkcp::client::ClientDriverHandle,
    owner_stop: &'a CancellationToken,
}

#[derive(Clone, Default)]
pub struct TlsSessionMeta {
    pub tls_auth_gen: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
    pub client_cert_gen: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
    pub cert_not_after_unix_secs: Option<i64>,
    pub ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
}

impl TlsSessionMeta {
    #[must_use]
    pub fn into_guard(self) -> crate::raw_tls_config::ClientTlsSessionGuard {
        crate::raw_tls_config::ClientTlsSessionGuard {
            tls_auth_gen: self.tls_auth_gen,
            client_cert_gen: self.client_cert_gen,
            cert_not_after_unix_secs: self.cert_not_after_unix_secs,
            ntp_clock: self.ntp_clock,
        }
    }

    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.clone().into_guard().is_stale()
    }
}

#[derive(Clone)]
pub struct PreparedTlsClient {
    pub(super) config: Arc<rustls::ClientConfig>,
    pub(super) server_name: ServerName<'static>,
    pub(super) versions: weneed_config_adapter::TlsVersions,
    pub(super) require_tls13: bool,
    pub(super) ech: Option<crate::ech_client::PreparedClientEch>,
    pub(super) tls_auth_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub(super) client_cert_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub(super) client_cert_resolver: Option<Arc<crate::live_reload::LiveClientCertResolver>>,
    pub(super) static_client_leaf_der: Option<rustls::pki_types::CertificateDer<'static>>,
    pub(super) ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
}

impl PreparedTlsClient {
    /// Prepares a reusable TLS client configuration from a raw TLS client plan.
    ///
    /// # Errors
    /// Returns a [`VlessRawPrepareError`] if the TLS configuration, ECH config, or server name is invalid.
    pub fn prepare(
        plan: &weneed_config_adapter::RawTlsClientPlan,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_roots(plan, None)
    }

    pub(super) fn prepare_with_roots(
        plan: &weneed_config_adapter::RawTlsClientPlan,
        roots: Option<&rustls::RootCertStore>,
    ) -> Result<Self, VlessRawPrepareError> {
        let meta = match roots {
            Some(roots) => crate::raw_tls_config::prepared_client_with_roots_meta(plan, roots)
                .map_err(VlessRawPrepareError::TlsConfiguration)?,
            None => crate::raw_tls_config::prepared_client_meta(plan)
                .map_err(VlessRawPrepareError::TlsConfiguration)?,
        };
        let ech = crate::ech_client::PreparedClientEch::prepare_raw(plan, roots, false, false)
            .map_err(VlessRawPrepareError::TlsConfiguration)?;
        let server_name = crate::client_tls_verifier::effective_client_server_name(plan, None)
            .map_err(VlessRawPrepareError::TlsConfiguration)?;
        Ok(Self {
            config: meta.config,
            server_name,
            versions: plan.options().versions,
            require_tls13: false,
            ech,
            tls_auth_gen: meta.tls_auth_gen,
            client_cert_gen: meta.client_cert_gen,
            client_cert_resolver: meta.client_cert_resolver,
            static_client_leaf_der: meta.static_client_leaf_der,
            ntp_clock: meta.ntp_clock,
        })
    }

    #[must_use]
    pub const fn with_require_tls13(mut self, require_tls13: bool) -> Self {
        self.require_tls13 = require_tls13;
        self
    }

    pub fn capture_session_meta<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &RawTlsAsyncStream<IO>,
    ) -> TlsSessionMeta {
        let server_not_after = stream
            .peer_certificates()
            .and_then(crate::raw_tls_config::min_cert_chain_not_after_unix_secs);
        let client_leaf = self
            .static_client_leaf_der
            .clone()
            .or_else(|| {
                self.client_cert_resolver
                    .as_ref()
                    .and_then(|resolver| resolver.current_leaf_der())
            });
        let client_not_after = client_leaf
            .as_ref()
            .and_then(|der| crate::raw_tls_config::cert_not_after_unix_secs(der.as_ref()));
        let cert_not_after_unix_secs = match (server_not_after, client_not_after) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        TlsSessionMeta {
            tls_auth_gen: self
                .tls_auth_gen
                .as_ref()
                .map(|g| (Arc::clone(g), g.load(Ordering::Acquire))),
            client_cert_gen: self
                .client_cert_gen
                .as_ref()
                .map(|g| (Arc::clone(g), g.load(Ordering::Acquire))),
            cert_not_after_unix_secs,
            ntp_clock: self.ntp_clock.clone(),
        }
    }

    pub fn capture_raw_io_meta(&self, io: &RawIo) -> TlsSessionMeta {
        if let Some(stream) = io.tls_stream() {
            return self.capture_session_meta(stream);
        }
        let server_not_after = io.tls_server_cert_not_after_unix_secs();
        let client_leaf = self
            .static_client_leaf_der
            .clone()
            .or_else(|| {
                self.client_cert_resolver
                    .as_ref()
                    .and_then(|resolver| resolver.current_leaf_der())
            });
        let client_not_after = client_leaf
            .as_ref()
            .and_then(|der| crate::raw_tls_config::cert_not_after_unix_secs(der.as_ref()));
        let cert_not_after_unix_secs = match (server_not_after, client_not_after) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        TlsSessionMeta {
            tls_auth_gen: self
                .tls_auth_gen
                .as_ref()
                .map(|g| (Arc::clone(g), g.load(Ordering::Acquire))),
            client_cert_gen: self
                .client_cert_gen
                .as_ref()
                .map(|g| (Arc::clone(g), g.load(Ordering::Acquire))),
            cert_not_after_unix_secs,
            ntp_clock: self.ntp_clock.clone(),
        }
    }

    async fn with_ech_retry<T, F, Fut>(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        mut run: F,
    ) -> Result<T, VlessRawFailure>
    where
        F: FnMut(Arc<rustls::ClientConfig>) -> Fut,
        Fut: std::future::Future<Output = Result<T, VlessRawFailure>>,
    {
        let Some(ech) = &self.ech else {
            return run(Arc::clone(&self.config)).await;
        };
        let attempt1 = ech
            .resolve_async(&self.config, deadline)
            .await
            .map_err(|err| VlessRawFailure::tls(Phase::Authentication, &err))?;
        match run(Arc::clone(&attempt1.config)).await {
            Ok(ready) => {
                attempt1.mark_authenticated();
                Ok(ready)
            }
            Err(err) => {
                if !cancel.is_cancelled()
                    && Instant::now() < deadline
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let attempt2 =
                        match ech.build_retry_attempt(&self.config, &retry_bytes, deadline) {
                            Ok(attempt2) => attempt2,
                            Err(e) => {
                                attempt1.mark_failed();
                                return Err(VlessRawFailure::tls(Phase::Authentication, &e));
                            }
                        };
                    match run(Arc::clone(&attempt2.config)).await {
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
                    Err(err)
                }
            }
        }
    }

    /// Connects to a Unix domain socket and performs TLS (with optional ECH retry) authentication.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the Unix socket connection or TLS handshake fails.
    #[cfg(unix)]
    pub async fn connect_unix_and_authenticate(
        &self,
        platform: &PlatformNetwork,
        path: &str,
        buffers: crate::unix_outbound::UnixDialBuffers,
        expected_scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<(RawTlsAsyncStream<tokio::net::UnixStream>, crate::PathLease, TlsSessionMeta), VlessRawFailure> {
        self.with_ech_retry(ctx.deadline, ctx.cancel, |config| async move {
            self.connect_unix_and_authenticate_once(
                &config,
                platform,
                path,
                buffers,
                expected_scope,
                ctx,
            )
            .await
        })
        .await
    }

    #[cfg(unix)]
    async fn connect_unix_and_authenticate_once(
        &self,
        config: &Arc<rustls::ClientConfig>,
        platform: &PlatformNetwork,
        path: &str,
        buffers: crate::unix_outbound::UnixDialBuffers,
        expected_scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<(RawTlsAsyncStream<tokio::net::UnixStream>, crate::PathLease, TlsSessionMeta), VlessRawFailure> {
        let (socket, lease) = crate::unix_outbound::connect_outbound_unix_stream(
            platform,
            path,
            buffers,
            ctx.deadline,
            ctx.cancel,
            expected_scope,
        )
        .await?;
        ctx.facts.update(|s| s.tcp_connected_at = Some(Instant::now()));
        let stream = self
            .handshake_tls_io(config, socket, ctx, Some(&lease))
            .await?;
        let meta = self.capture_session_meta(&stream);
        Ok((stream, lease, meta))
    }

    /// Connects to a detour destination over TCP and performs TLS (with optional ECH retry) authentication.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if detour TCP dialing, TLS handshake, or lease publication fails.
    pub async fn connect_detour_and_authenticate(
        &self,
        platform: &PlatformNetwork,
        target: Destination,
        scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<
        (
            RawIo,
            crate::PathLease,
            Option<crate::connection_budget::ConnectionPermit>,
            usize,
        ),
        VlessRawFailure,
    > {
        self.with_ech_retry(ctx.deadline, ctx.cancel, |config| {
            let target = target.clone();
            async move {
                self.connect_detour_and_authenticate_once(&config, platform, target, scope, ctx)
                    .await
            }
        })
        .await
    }

    async fn connect_detour_and_authenticate_once(
        &self,
        config: &Arc<rustls::ClientConfig>,
        platform: &PlatformNetwork,
        target: Destination,
        scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<
        (
            RawIo,
            crate::PathLease,
            Option<crate::connection_budget::ConnectionPermit>,
            usize,
        ),
        VlessRawFailure,
    > {
        let (socket, lease, reservation, locked_member) = crate::raw_native::connect_detour_plain_tcp(
            platform,
            target,
            ctx.deadline,
            scope,
            ctx.cancel,
            ctx.facts,
        )
        .await?;
        let io = self
            .authenticate_with_config(config, socket, None, ctx, &lease)
            .await?;
        platform
            .network_authority()
            .publish_candidate(&lease)
            .map_err(|error| {
                VlessRawFailure::new(
                    Phase::Authentication,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                )
            })?;
        Ok((io, lease, reservation, locked_member))
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) fn with_ech_role(mut self, role: crate::ech_client::EchPairRole) -> Self {
        self.ech = Some(match self.ech {
            Some(ech) => ech.with_role(role),
            None => crate::ech_client::PreparedClientEch::gate_only(role),
        });
        self
    }

    /// Connects to a TCP socket address and performs TLS (with optional ECH retry) authentication.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if TCP dialing, TLS handshake, or lease publication fails.
    pub async fn connect_and_authenticate(
        &self,
        platform: &PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        server: SocketAddr,
        source: Option<IpAddr>,
        scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<(RawIo, crate::PathLease, Option<crate::connection_budget::ConnectionPermit>, SocketAddr), VlessRawFailure> {
        self.connect_and_authenticate_candidates_with_ctx(
            platform,
            purpose,
            &[(server, source)],
            scope,
            ctx,
        )
        .await
    }

    /// Connects to one of the candidate TCP socket addresses and performs TLS (with optional ECH retry) authentication.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if TCP dialing, TLS handshake, or lease publication fails.
    pub async fn connect_and_authenticate_candidates_with_ctx(
        &self,
        platform: &PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        candidates: &[(SocketAddr, Option<IpAddr>)],
        scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<(RawIo, crate::PathLease, Option<crate::connection_budget::ConnectionPermit>, SocketAddr), VlessRawFailure> {
        self.with_ech_retry(ctx.deadline, ctx.cancel, |config| async move {
            self.connect_and_authenticate_once(
                &config,
                platform,
                purpose,
                candidates,
                scope,
                ctx,
            )
            .await
        })
        .await
    }

    pub(super) async fn connect_and_authenticate_once(
        &self,
        config: &Arc<rustls::ClientConfig>,
        platform: &PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        candidates: &[(SocketAddr, Option<IpAddr>)],
        scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<(RawIo, crate::PathLease, Option<crate::connection_budget::ConnectionPermit>, SocketAddr), VlessRawFailure> {
        let anti_dpi = platform.effective_tcp_anti_dpi(false, None, None);
        let (socket, lease, reservation) =
            crate::raw_native::connect_plain_tcp_platform_candidates(
                platform,
                purpose,
                candidates,
                ctx.deadline,
                scope,
                ctx.cancel,
                ctx.facts,
                anti_dpi.is_some(),
            )
            .await?;
        let fallback_peer = candidates
            .first()
            .map_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), |(a, _)| *a);
        let peer = socket
            .peer_addr()
            .map_or(fallback_peer, |a| SocketAddr::new(a.ip().to_canonical(), a.port()));
        let hs_deadline = platform
            .handshake_timeout()
            .and_then(|t| Instant::now().checked_add(t))
            .map_or(ctx.deadline, |capped| ctx.deadline.min(capped));
        let hs_ctx = TlsHandshakeContext {
            deadline: hs_deadline,
            ..ctx
        };
        let io = self
            .authenticate_platform_with_config(config, socket, anti_dpi, hs_ctx, &lease)
            .await?;
        platform
            .network_authority()
            .publish_candidate(&lease)
            .map_err(|error| {
                VlessRawFailure::new(
                    Phase::Authentication,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                )
            })?;
        Ok((io, lease, reservation, peer))
    }

    /// Dials an mKCP target and performs TLS (with optional ECH retry) authentication over the mKCP stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing mKCP or completing the TLS handshake fails.
    #[cfg(feature = "transport-mkcp")]
    pub async fn authenticate_mkcp(
        &self,
        platform: &PlatformNetwork,
        target: &crate::server_resolution::ResolvedServerTarget,
        source: Option<IpAddr>,
        options: &crate::mkcp::Options,
        owner: &crate::mkcp::client::ClientDriverHandle,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        self.authenticate_mkcp_with_sources(
            platform,
            target,
            MkcpDialSources::from_single(source),
            options,
            owner,
            ctx,
        )
        .await
    }

    /// Dials an mKCP target with per-family bind sources and performs bounded multi-IP TLS
    /// authentication (with optional ECH retry), tearing down failed mKCP drivers synchronously
    /// before advancing to the next candidate.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if all mKCP candidates fail to connect or complete TLS
    /// authentication, or if a terminal cancellation/policy/admission failure occurs.
    #[cfg(feature = "transport-mkcp")]
    pub async fn authenticate_mkcp_with_sources(
        &self,
        platform: &PlatformNetwork,
        target: &crate::server_resolution::ResolvedServerTarget,
        sources: MkcpDialSources,
        options: &crate::mkcp::Options,
        owner: &crate::mkcp::client::ClientDriverHandle,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        self.with_ech_retry(ctx.deadline, ctx.cancel, |config| async move {
            self.authenticate_mkcp_once(
                &config,
                platform,
                target,
                sources,
                (options, owner),
                ctx,
            )
            .await
        })
        .await
    }

    #[cfg(feature = "transport-mkcp")]
    async fn authenticate_mkcp_prepared_attempt(
        &self,
        config: &Arc<rustls::ClientConfig>,
        prepared: PreparedMkcpAttempt,
        owner: &crate::mkcp::client::ClientDriverHandle,
        owner_stop: &CancellationToken,
        hs_ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        let (io, mut driver, lease) = prepared;
        let peer_close = io.peer_close();
        let mut driver_done = false;
        let hs_result = {
            let handshake = self.handshake_tls_io(config, io, hs_ctx, Some(&lease));
            tokio::pin!(handshake);
            loop {
                tokio::select! {
                    biased;
                    () = owner_stop.cancelled() => {
                        break Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
                    }
                    res = &mut handshake => break res,
                    _end = &mut driver, if !driver_done => {
                        driver_done = true;
                    }
                }
            }
        };
        let stream = hs_result?;
        if !driver_done {
            owner
                .spawn(driver)
                .map_err(|error| VlessRawFailure::io(Phase::Authentication, &error))?;
        }
        Ok(RawIo::with_network_lease(
            RawIo::MkcpTls {
                stream: Box::new(stream),
                peer_close,
            },
            lease,
        ))
    }

    #[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
    async fn authenticate_mkcp_detour_domain(
        &self,
        env: &MkcpTlsAttemptEnv<'_>,
        detour: &crate::dial_detour::DetourDialer,
        dest: Destination,
        scope: Option<crate::ResolverScope>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        let now = Instant::now();
        if ctx.cancel.is_cancelled() || env.owner_stop.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        if now >= ctx.deadline {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
        }
        let params = MkcpDialParams {
            platform: env.platform,
            options: env.options,
            deadline: ctx.deadline,
            cancel: ctx.cancel,
        };
        let prepared = prepare_mkcp_detour_destination(&params, detour, dest, scope).await?;
        let hs_ctx = TlsHandshakeContext {
            deadline: mkcp_tls_handshake_deadline(env.platform, now, ctx.deadline),
            ..ctx
        };
        self.authenticate_mkcp_prepared_attempt(
            env.config,
            prepared,
            env.owner,
            env.owner_stop,
            hs_ctx,
        )
        .await
    }

    #[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
    async fn authenticate_mkcp_detour(
        &self,
        env: &MkcpTlsAttemptEnv<'_>,
        detour: &crate::dial_detour::DetourDialer,
        target: &crate::server_resolution::ResolvedServerTarget,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        match target {
            crate::server_resolution::ResolvedServerTarget::DetourDomain {
                domain,
                port,
                scope,
            } => {
                let dest = Destination::new(
                    weneed_routing_core::Network::Udp,
                    weneed_routing_core::Host::Domain(domain.clone()),
                    *port,
                );
                self.authenticate_mkcp_detour_domain(env, detour, dest, *scope, ctx)
                    .await
            }
            crate::server_resolution::ResolvedServerTarget::Socket {
                candidates, scope, ..
            } => {
                let ordered = mkcp_ordered_candidates(env.platform, candidates);
                if ordered.is_empty() {
                    return Err(VlessRawFailure::new(
                        Phase::Connect,
                        Kind::Io(io::ErrorKind::HostUnreachable),
                    ));
                }
                let total = ordered.len();
                let mut last_err = None;
                for (idx, server) in ordered.into_iter().enumerate() {
                    if ctx.cancel.is_cancelled() || env.owner_stop.is_cancelled() {
                        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
                    }
                    let now = Instant::now();
                    if now >= ctx.deadline {
                        return Err(last_err.unwrap_or_else(|| {
                            VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                        }));
                    }
                    if idx > 0 {
                        ctx.facts.update(|s| s.transport_dropped_at = None);
                    }
                    let attempt_deadline =
                        slice_mkcp_attempt_deadline(now, ctx.deadline, total.saturating_sub(idx));
                    let params = MkcpDialParams {
                        platform: env.platform,
                        options: env.options,
                        deadline: attempt_deadline,
                        cancel: ctx.cancel,
                    };
                    let dest = Destination::new(
                        weneed_routing_core::Network::Udp,
                        weneed_routing_core::Host::Ip(server.ip().to_canonical()),
                        server.port(),
                    );
                    let prepared =
                        match prepare_mkcp_detour_destination(&params, detour, dest, *scope).await {
                            Ok(prepared) => prepared,
                            Err(err) => {
                                if is_terminal_mkcp_tls_failure(&err) || idx + 1 >= total {
                                    return Err(err);
                                }
                                last_err = Some(err);
                                continue;
                            }
                        };
                    let hs_ctx = TlsHandshakeContext {
                        deadline: mkcp_tls_handshake_deadline(env.platform, now, attempt_deadline),
                        ..ctx
                    };
                    match self
                        .authenticate_mkcp_prepared_attempt(
                            env.config,
                            prepared,
                            env.owner,
                            env.owner_stop,
                            hs_ctx,
                        )
                        .await
                    {
                        Ok(raw_io) => return Ok(raw_io),
                        Err(err) => {
                            if is_terminal_mkcp_tls_failure(&err) {
                                return Err(err);
                            }
                            last_err = Some(err);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
                }))
            }
        }
    }

    #[cfg(feature = "transport-mkcp")]
    async fn authenticate_mkcp_direct(
        &self,
        env: &MkcpTlsAttemptEnv<'_>,
        target: &crate::server_resolution::ResolvedServerTarget,
        sources: MkcpDialSources,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        let crate::server_resolution::ResolvedServerTarget::Socket {
            candidates, scope, ..
        } = target
        else {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
        };
        let ordered = mkcp_ordered_candidates(env.platform, candidates);
        if ordered.is_empty() {
            return Err(VlessRawFailure::new(
                Phase::Connect,
                Kind::Io(io::ErrorKind::HostUnreachable),
            ));
        }
        let total = ordered.len();
        let mut last_err = None;
        for (idx, server) in ordered.into_iter().enumerate() {
            if ctx.cancel.is_cancelled() || env.owner_stop.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            let now = Instant::now();
            if now >= ctx.deadline {
                return Err(last_err.unwrap_or_else(|| {
                    VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                }));
            }
            if idx > 0 {
                ctx.facts.update(|s| s.transport_dropped_at = None);
            }
            let attempt_deadline =
                slice_mkcp_attempt_deadline(now, ctx.deadline, total.saturating_sub(idx));
            let params = MkcpDialParams {
                platform: env.platform,
                options: env.options,
                deadline: attempt_deadline,
                cancel: ctx.cancel,
            };
            let source = sources.for_addr(server);
            let prepared = match prepare_mkcp_direct_candidate(&params, server, source, *scope) {
                Ok(prepared) => prepared,
                Err(err) => {
                    if is_terminal_mkcp_tls_failure(&err) || idx + 1 >= total {
                        return Err(err);
                    }
                    last_err = Some(err);
                    continue;
                }
            };
            let hs_ctx = TlsHandshakeContext {
                deadline: mkcp_tls_handshake_deadline(env.platform, now, attempt_deadline),
                ..ctx
            };
            match self
                .authenticate_mkcp_prepared_attempt(
                    env.config,
                    prepared,
                    env.owner,
                    env.owner_stop,
                    hs_ctx,
                )
                .await
            {
                Ok(raw_io) => return Ok(raw_io),
                Err(err) => {
                    if is_terminal_mkcp_tls_failure(&err) {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
        }))
    }

    #[cfg(feature = "transport-mkcp")]
    pub(super) async fn authenticate_mkcp_once(
        &self,
        config: &Arc<rustls::ClientConfig>,
        platform: &PlatformNetwork,
        target: &crate::server_resolution::ResolvedServerTarget,
        sources: MkcpDialSources,
        mkcp: (&crate::mkcp::Options, &crate::mkcp::client::ClientDriverHandle),
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        let (options, owner) = mkcp;
        let owner_stop = owner
            .check_admissible()
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
        let env = MkcpTlsAttemptEnv {
            config,
            platform,
            options,
            owner,
            owner_stop: &owner_stop,
        };

        #[cfg(feature = "tun-tcp")]
        if let Some(detour) = platform.detour_dialer() {
            return self
                .authenticate_mkcp_detour(&env, &detour, target, ctx)
                .await;
        }

        self.authenticate_mkcp_direct(&env, target, sources, ctx)
            .await
    }

    /// Performs a TLS client handshake on an already-connected TCP stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the TLS handshake fails, times out, or is cancelled.
    pub async fn authenticate(
        &self,
        socket: tokio::net::TcpStream,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        counters: &RawCounters,
        lease: &crate::PathLease,
    ) -> Result<RawIo, VlessRawFailure> {
        self.authenticate_with_config(
            &self.config,
            socket,
            None,
            TlsHandshakeContext {
                deadline,
                cancel,
                facts,
                counters,
            },
            lease,
        )
        .await
    }

    pub(super) async fn authenticate_with_config(
        &self,
        config: &Arc<rustls::ClientConfig>,
        socket: tokio::net::TcpStream,
        anti_dpi: Option<crate::anti_dpi::AntiDpiTcpConfig>,
        ctx: TlsHandshakeContext<'_>,
        lease: &crate::PathLease,
    ) -> Result<RawIo, VlessRawFailure> {
        self.authenticate_platform_with_config(
            config,
            weneed_platform_net::PlatformTcpStream::Connected(socket),
            anti_dpi,
            ctx,
            lease,
        )
        .await
    }

    pub(super) async fn authenticate_platform_with_config(
        &self,
        config: &Arc<rustls::ClientConfig>,
        socket: weneed_platform_net::PlatformTcpStream,
        anti_dpi: Option<crate::anti_dpi::AntiDpiTcpConfig>,
        ctx: TlsHandshakeContext<'_>,
        lease: &crate::PathLease,
    ) -> Result<RawIo, VlessRawFailure> {
        match socket {
            weneed_platform_net::PlatformTcpStream::Connected(tcp) => {
                if let Some(anti_dpi_cfg) = anti_dpi {
                    let wrapped = crate::anti_dpi::AntiDpiTcpStream::new(tcp, anti_dpi_cfg);
                    let stream = self
                        .handshake_tls_io(config, wrapped, ctx, Some(lease))
                        .await?;
                    return Ok(RawIo::AntiDpiTls(Box::new(stream)));
                }
                let stream = self
                    .handshake_tls_io(config, tcp, ctx, Some(lease))
                    .await?;
                Ok(RawIo::Tls(Box::new(stream)))
            }
            weneed_platform_net::PlatformTcpStream::DeferredTfo(tfo) => {
                let _ = anti_dpi;
                let stream = self
                    .handshake_tls_io(config, *tfo, ctx, Some(lease))
                    .await?;
                Ok(RawIo::TfoTls(Box::new(stream)))
            }
        }
    }

    pub(super) async fn handshake_tls_io<IO>(
        &self,
        config: &Arc<rustls::ClientConfig>,
        io: IO,
        ctx: TlsHandshakeContext<'_>,
        lease: Option<&crate::PathLease>,
    ) -> Result<RawTlsAsyncStream<IO>, VlessRawFailure>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let TlsHandshakeContext {
            deadline,
            cancel,
            facts,
            counters,
        } = ctx;
        let mut connection =
            rustls::ClientConnection::new(Arc::clone(config), self.server_name.clone())
                .map_err(|_| VlessRawFailure::new(Phase::Authentication, Kind::Tls))?;
        // Explicitly retain rustls' existing 64 KiB output ceiling.
        connection.set_buffer_limit(Some(64 * 1024));
        let mut stream = RawTlsAsyncStream::new(io, connection, Arc::clone(facts))
            .with_client_config_ktls(config);
        let _handshake = LiveGuard::new(&counters.tls_handshakes);
        facts.update(|s| s.tls_handshake_started_at = Some(Instant::now()));
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
            }
            () = async {
                match lease {
                    Some(lease) => lease.cancelled_by(NetworkOwnerKind::RawEstablishment).await,
                    None => std::future::pending().await,
                }
            } => {
                return Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                return Err(VlessRawFailure::new(Phase::Authentication, Kind::Deadline));
            }
            result = stream.complete_handshake() => {
                result.map_err(|error| {
                    if error.kind() == io::ErrorKind::UnexpectedEof {
                        VlessRawFailure::new(Phase::Authentication, Kind::HandshakeEof)
                    } else {
                        VlessRawFailure::tls(Phase::Authentication, &error)
                    }
                })?;
            }
        }
        if cancel.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(VlessRawFailure::new(Phase::Authentication, Kind::Deadline));
        }
        let Some(version) = stream.negotiated_protocol_version().filter(|version| {
            if self.require_tls13 && *version != TLSv1_3 {
                return false;
            }
            matches!(
                (self.versions, *version),
                (Tls12 | Tls12And13, TLSv1_2) | (Tls13 | Tls12And13, TLSv1_3)
            )
        }) else {
            return Err(VlessRawFailure::new(
                Phase::Authentication,
                Kind::ProtocolVersion,
            ));
        };
        let alpn = stream
            .negotiated_alpn()
            .map(|bytes| bytes.escape_ascii().to_string());
        let completed = Instant::now();
        facts.update(|s| {
            s.tls_handshake_completed_at = Some(completed);
            s.authenticated_at = Some(completed);
            s.tcp_or_tls_ready_at = Some(completed);
            s.negotiated_tls_version = Some(u16::from(version));
            s.negotiated_alpn_escaped = alpn;
        });
        let guard = self.capture_session_meta(&stream).into_guard();
        facts.set_tls_session_guard(guard.clone());
        stream.set_tls_session_guard(guard);
        Ok(stream)
    }
}

/// Enforces the post-handshake negotiated `TLSv1_3` runtime gate for unencrypted
/// Vision (`RawBodyKind::Vision`) over TLS.
///
/// Even when the underlying TLS client config permitted `Tls12And13` and the
/// peer negotiated TLS 1.2, unencrypted VLESS/Trojan Vision rejects non-`TLSv1_3`
/// with `VlessRawFailureKind::ProtocolVersion` before transmitting any header.
pub(super) fn enforce_unencrypted_vision_tls13(
    security: crate::vless_raw_state::VlessRawSecurity,
    body: crate::vless_raw_body::RawBodyKind,
    facts: &RawSessionFacts,
) -> Result<(), VlessRawFailure> {
    if security == crate::vless_raw_state::VlessRawSecurity::Tls
        && body == crate::vless_raw_body::RawBodyKind::Vision
        && facts.snapshot().negotiated_tls_version != Some(u16::from(TLSv1_3))
    {
        return Err(facts.fail(VlessRawFailure::new(
            Phase::Authentication,
            Kind::ProtocolVersion,
        )));
    }
    Ok(())
}

#[cfg(feature = "transport-mkcp")]
fn slice_mkcp_attempt_deadline(
    now: Instant,
    overall_deadline: Instant,
    remaining_attempts: usize,
) -> Instant {
    if remaining_attempts <= 1 {
        return overall_deadline;
    }
    let rem = overall_deadline.saturating_duration_since(now);
    let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX).max(1);
    let slice = (rem / divisor).max(std::time::Duration::from_millis(1));
    now.checked_add(slice)
        .map_or(overall_deadline, |t| t.min(overall_deadline))
}

#[cfg(feature = "transport-mkcp")]
fn mkcp_tls_handshake_deadline(
    platform: &PlatformNetwork,
    now: Instant,
    attempt_deadline: Instant,
) -> Instant {
    platform
        .handshake_timeout()
        .and_then(|t| now.checked_add(t))
        .map_or(attempt_deadline, |capped| attempt_deadline.min(capped))
}

#[cfg(feature = "transport-mkcp")]
const fn is_terminal_mkcp_tls_failure(err: &VlessRawFailure) -> bool {
    use crate::PlatformPolicyError;
    matches!(
        err.kind,
        Kind::Cancelled
            | Kind::Platform(
                PlatformNetworkError::Cancelled
                    | PlatformNetworkError::NetworkAdmission(_)
                    | PlatformNetworkError::OutboundSocketLimit
                    | PlatformNetworkError::UnsupportedPurpose { .. }
                    | PlatformNetworkError::PurposeKindMismatch
                    | PlatformNetworkError::PolicyPanicked
                    | PlatformNetworkError::PolicyDenied {
                        reason: PlatformPolicyError::Denied
                            | PlatformPolicyError::Unavailable
                            | PlatformPolicyError::InterfaceUnavailable,
                    }
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener as StdTcpListener;
    use std::time::Duration;
    use weneed_routing_core::{Host, Network};

    use crate::vless_raw_body::RawBodyKind;
    use crate::vless_raw_native::types::RawEndpoint;
    use crate::vless_raw_state::VlessRawSecurity;

    pub(super) fn test_tls_configs(
        server_version: &'static rustls::SupportedProtocolVersion,
    ) -> (Arc<rustls::ServerConfig>, PreparedTlsClient) {
        let cert = rcgen::generate_simple_self_signed(vec!["vision-tls.test".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            cert.signing_key.serialize_der().into(),
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[server_version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_cfg.send_tls13_tickets = 0;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.resumption = rustls::client::Resumption::disabled();

        let prepared = PreparedTlsClient {
            config: Arc::new(client_cfg),
            server_name: ServerName::try_from("vision-tls.test".to_owned()).unwrap(),
            versions: Tls12And13,
            require_tls13: false,
            ech: None,
            tls_auth_gen: None,
            client_cert_gen: None,
            client_cert_resolver: None,
            static_client_leaf_der: None,
            ntp_clock: None,
        };
        (Arc::new(server_cfg), prepared)
    }

    fn spawn_single_tls_server(
        server_cfg: Arc<rustls::ServerConfig>,
    ) -> (SocketAddr, std::thread::JoinHandle<usize>) {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut srv = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 64];
            srv.read(&mut buf).unwrap_or(0)
        });
        (addr, handle)
    }

    #[test]
    fn enforce_unencrypted_vision_tls13_matrix() {
        let make_facts = |ver: Option<rustls::ProtocolVersion>| {
            let f = RawSessionFacts::new();
            f.update(|s| s.negotiated_tls_version = ver.map(u16::from));
            f
        };

        // Unencrypted Vision + TLS MUST reject TLS 1.2 and None with ProtocolVersion.
        for bad_ver in [None, Some(TLSv1_2)] {
            let err = enforce_unencrypted_vision_tls13(
                VlessRawSecurity::Tls,
                RawBodyKind::Vision,
                &make_facts(bad_ver),
            )
            .unwrap_err();
            assert_eq!(err.phase, Phase::Authentication);
            assert_eq!(err.kind, Kind::ProtocolVersion);
        }

        // Unencrypted Vision + TLS 1.3 passes.
        assert!(
            enforce_unencrypted_vision_tls13(
                VlessRawSecurity::Tls,
                RawBodyKind::Vision,
                &make_facts(Some(TLSv1_3)),
            )
            .is_ok()
        );

        // Encrypted Vision + outer TLS 1.2 is allowed, as is Plain + TLS 1.2.
        for body in [RawBodyKind::VisionEncrypted, RawBodyKind::Plain, RawBodyKind::Encrypted] {
            assert!(
                enforce_unencrypted_vision_tls13(
                    VlessRawSecurity::Tls,
                    body,
                    &make_facts(Some(TLSv1_2)),
                )
                .is_ok()
            );
        }

        // Non-TLS security (Reality) is unaffected by the TLS branch.
        assert!(
            enforce_unencrypted_vision_tls13(
                VlessRawSecurity::Reality,
                RawBodyKind::Vision,
                &make_facts(Some(TLSv1_3)),
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn prepared_tls_client_require_tls13_rejects_tls12_and_accepts_tls13() {
        for (proto, expect_ok) in [
            (&rustls::version::TLS12, false),
            (&rustls::version::TLS13, true),
        ] {
            let (server_cfg, base_client) = test_tls_configs(proto);
            let (addr, server_thread) = spawn_single_tls_server(server_cfg);

            // Client allows Tls12And13 at the rustls layer, but require_tls13 enforces post-handshake TLSv1_3.
            let client = base_client.with_require_tls13(true);
            let platform = PlatformNetwork::default();
            let facts = Arc::new(RawSessionFacts::new());
            let counters = RawCounters::default();
            let cancel = CancellationToken::new();
            let res = client
                .connect_and_authenticate(
                    &platform,
                    PlatformNetworkPurpose::VlessRawTcp,
                    addr,
                    None,
                    None,
                    TlsHandshakeContext {
                        deadline: Instant::now() + Duration::from_secs(5),
                        cancel: &cancel,
                        facts: &facts,
                        counters: &counters,
                    },
                )
                .await;
            if expect_ok {
                assert!(
                    res.is_ok(),
                    "TLS 1.3 handshake should pass: {}",
                    res.err().map_or_default(|e| format!("{e:?}"))
                );
                assert_eq!(
                    facts.snapshot().negotiated_tls_version,
                    Some(u16::from(TLSv1_3))
                );
            } else {
                let Err(err) = res else {
                    panic!("TLS 1.2 handshake must be rejected when require_tls13=true");
                };
                assert_eq!(err.phase, Phase::Authentication);
                assert_eq!(err.kind, Kind::ProtocolVersion);
            }
            drop(res);
            let _ = server_thread.join();
        }
    }

    #[tokio::test]
    async fn unencrypted_vless_vision_endpoint_rejects_tls12_on_begin_and_reverse() {
        for is_reverse in [false, true] {
            let (server_cfg, tls12_and_13_client) = test_tls_configs(&rustls::version::TLS12);
            let (addr, server_thread) = spawn_single_tls_server(server_cfg);

            let json = format!(
                r#"{{
                  "inbound": [{{
                    "tag": "in-socks",
                    "protocol": "socks",
                    "listen": {{ "address": "127.0.0.1", "port": 1080 }}
                  }}],
                  "outbound": [{{
                    "tag": "vless-vision",
                    "protocol": "vless",
                    "server": {{ "address": "127.0.0.1", "port": {} }},
                    "settings": {{
                      "uuid": "22222222-2222-4222-8222-222222222222",
                      "flow": "vision"
                    }},
                    "security": {{
                      "type": "tls",
                      "settings": {{
                        "serverName": "vision-tls.test",
                        "minVersion": "1.3",
                        "insecure": true
                      }}
                    }}
                  }}],
                  "route": {{ "final": "vless-vision" }}
                }}"#,
                addr.port()
            );
            let parsed = weneed_config_adapter::parse_native_config_json(&json).unwrap();
            let outbound = &parsed.outbounds()[0];
            let mut ep = RawEndpoint::prepare(
                outbound,
                crate::vless_raw_native::RawEndpointPrepareContext {
                    platform: PlatformNetwork::default(),
                    download_platform: None,
                    client: None,
                    counters: Arc::new(RawCounters::default()),
                    resolution_backend: None,
                    selector: Arc::new(weneed_routing_core::FirstAddress),
                    ws_domain_mode: crate::vless_raw_native::WsDomainResolutionMode::Startup,
                    quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
                    quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
                    runtime: None,
                },
            )
            .unwrap();
            // Simulate a runtime TLS client config permitting Tls12And13 to prove the post-handshake Vision gate.
            ep.tls = Some(tls12_and_13_client);

            let facts = Arc::new(RawSessionFacts::new());
            let cancel = CancellationToken::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            let err = if is_reverse {
                match ep.begin_reverse(deadline, &cancel, Arc::clone(&facts)).await {
                    Ok(_) => panic!("reverse Vision + TLS 1.2 must fail"),
                    Err(e) => e,
                }
            } else {
                let dst = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 80);
                match ep.begin_scoped(&dst, deadline, &cancel, Arc::clone(&facts), None).await {
                    Ok(_) => panic!("forward Vision + TLS 1.2 must fail"),
                    Err(e) => e,
                }
            };
            assert_eq!(err.phase, Phase::Authentication);
            assert_eq!(err.kind, Kind::ProtocolVersion);
            let bytes_received = server_thread.join().unwrap();
            assert_eq!(
                bytes_received, 0,
                "VLESS header must NOT be sent after TLS 1.2 Vision rejection"
            );
        }
    }

    #[tokio::test]
    async fn trojan_vision_endpoint_rejects_tls12_on_begin_and_mux_carrier() {
        for is_mux in [false, true] {
            let (server_cfg, tls12_and_13_client) = test_tls_configs(&rustls::version::TLS12);
            let (addr, server_thread) = spawn_single_tls_server(server_cfg);

            let json = format!(
                r#"{{
                  "inbound": [{{
                    "tag": "in-socks",
                    "protocol": "socks",
                    "listen": {{ "address": "127.0.0.1", "port": 1080 }}
                  }}],
                  "outbound": [{{
                    "tag": "trojan-vision",
                    "protocol": "trojan",
                    "server": {{ "address": "127.0.0.1", "port": {} }},
                    "settings": {{
                      "password": "trojan-tls12-reject-pw",
                      "flow": "vision"
                    }},
                    "security": {{
                      "type": "tls",
                      "settings": {{
                        "serverName": "vision-tls.test",
                        "minVersion": "1.3",
                        "insecure": true
                      }}
                    }}
                  }}],
                  "route": {{ "final": "trojan-vision" }}
                }}"#,
                addr.port()
            );
            let parsed = weneed_config_adapter::parse_native_config_json(&json)
                .expect("parse Trojan Vision test config");
            let outbound = &parsed.outbounds()[0];
            let weneed_config_adapter::OutboundProtocolPlan::Trojan(_) =
                outbound.protocol()
            else {
                panic!("expected Trojan outbound plan");
            };
            let mut ep = RawEndpoint::prepare(
                outbound,
                crate::vless_raw_native::types::RawEndpointPrepareContext {
                    platform: PlatformNetwork::default(),
                    download_platform: None,
                    client: None,
                    counters: Arc::new(RawCounters::default()),
                    resolution_backend: None,
                    selector: Arc::new(weneed_routing_core::FirstAddress),
                    ws_domain_mode: crate::vless_raw_native::types::WsDomainResolutionMode::Startup,
                    quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
                    quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
                    runtime: None,
                },
            )
            .expect("prepare Trojan Vision endpoint");
            // Simulate a runtime TLS client config permitting Tls12And13 to prove the post-handshake Vision gate.
            ep.tls = Some(tls12_and_13_client);

            let facts = Arc::new(RawSessionFacts::new());
            let cancel = CancellationToken::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            let err = if is_mux {
                match ep
                    .open_mux_carrier(None, deadline, &cancel, Arc::clone(&facts), None)
                    .await
                {
                    Ok(_) => panic!("Trojan Vision XUDP mux + TLS 1.2 must fail"),
                    Err(e) => e,
                }
            } else {
                let dst =
                    Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 80);
                match ep
                    .begin_scoped(&dst, deadline, &cancel, Arc::clone(&facts), None)
                    .await
                {
                    Ok(_) => panic!("Trojan Vision TCP + TLS 1.2 must fail"),
                    Err(e) => e,
                }
            };
            assert_eq!(err.phase, Phase::Authentication);
            assert_eq!(err.kind, Kind::ProtocolVersion);
            let bytes_received = server_thread.join().expect("join TLS 1.2 server thread");
            assert_eq!(
                bytes_received, 0,
                "Trojan Vision header must NOT be sent after TLS 1.2 Vision rejection"
            );
        }
    }

    #[tokio::test]
    async fn tls_client_tfo_connect_uses_tfo_tls_ktls_probe_and_roundtrips() {
        use std::io::Write as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (server_cfg, client) = test_tls_configs(&rustls::version::TLS13);
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut srv = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 64];
            let n = srv.read(&mut buf).unwrap();
            srv.write_all(&buf[..n]).unwrap();
            srv.flush().unwrap();
        });

        let dial_cfg = weneed_platform_net::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(dial_cfg);
        let facts = Arc::new(RawSessionFacts::new());
        let counters = RawCounters::default();
        let cancel = CancellationToken::new();

        let (mut io, _lease, _permit, peer) = client
            .connect_and_authenticate(
                &platform,
                PlatformNetworkPurpose::VlessRawTcp,
                addr,
                None,
                None,
                TlsHandshakeContext {
                    deadline: Instant::now() + Duration::from_secs(5),
                    cancel: &cancel,
                    facts: &facts,
                    counters: &counters,
                },
            )
            .await
            .expect("TLS 1.3 handshake over deferred TFO must succeed");
        assert_eq!(peer, addr);
        assert_eq!(
            facts.snapshot().negotiated_tls_version,
            Some(u16::from(TLSv1_3))
        );
        assert!(io.tcp_stream_ref().is_some());
        assert!(io.tls_server_cert_not_after_unix_secs().is_some());
        assert!(io.tls_session_guard().is_some());

        #[cfg(any(windows, target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            match &io {
                RawIo::TfoTls(tfo_tls) => {
                    let probed = crate::tls_bridge::probe_ktls_socket(
                        tfo_tls.inner_ref().inner_ref(),
                    );
                    assert!(
                        matches!(probed, Some((_, false))),
                        "BoundedIo<DeferredTfoTcpStream> must downcast cleanly for kTLS after handshake"
                    );
                }
                _ => panic!("expected RawIo::TfoTls when dial.tcpFastOpen=true"),
            }
        }
        #[cfg(windows)]
        assert!(
            io.used_tfo_syn_data(),
            "Windows ConnectEx must send TLS ClientHello via TFO SYN+data"
        );

        let payload = b"d5e-tls-tfo-roundtrip-ok";
        io.write_all(payload).await.unwrap();
        io.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        io.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(io);
        server_thread.join().unwrap();
    }

}

#[cfg(all(test, feature = "transport-mkcp"))]
#[path = "../unit_tests/mkcp_tls_failover_tests.rs"]
mod mkcp_tls_failover_tests;
