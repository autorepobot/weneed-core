// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
use std::io;
#[cfg(feature = "transport-xhttp")]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "tun-tcp")]
use weneed_config_adapter::VlessFlow;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::Destination;
use weneed_routing_core::Host;

#[cfg(feature = "tun-tcp")]
use crate::dial_detour::PlatformNetworkDetourExt;
use crate::vless_raw_io::{OwnedRawIo, RawIo};
use crate::vless_raw_state::{
    LiveGuard, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, VlessRawSecurity,
};
use crate::PlatformNetwork;
#[cfg(any(feature = "transport-xhttp", feature = "tun-tcp"))]
use crate::PlatformNetworkError;
#[cfg(feature = "tun-tcp")]
use crate::PlatformNetworkPurpose;

#[cfg(feature = "transport-mkcp")]
use super::helpers::{MkcpDialSources, dial_mkcp_target_with_sources};
#[cfg(feature = "transport-httpupgrade")]
use super::helpers::request_io_failure;
use super::helpers::{
    RawTransportDialContext, connect_detour_destination_transport_with_ctx,
    connect_reality_client_io_candidates_with_ctx, connect_unix_transport_with_ctx,
    send_header_from,
};
use super::tls_client::{PreparedTlsClient, TlsHandshakeContext};
#[cfg(feature = "transport-xhttp")]
use super::types::{DownloadCarrier, ReservedDownload, XhttpDownloadEndpoint};
#[cfg(feature = "tun-tcp")]
use super::types::{
    NativeShadowsocksOutboundState, NativeShadowsocksUdpReady, NativeTrojanUdpCarrierReady,
};
use super::types::{PhysicalServer, RawEndpoint};

impl RawEndpoint {
    /// Connects the configured transport layer (XHTTP, TCP/TLS/REALITY, QUIC, mKCP, legacy HTTP).
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if resolution, dialing, security authentication, or transport framing setup fails.
    pub async fn connect_transport(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        Box::pin(async move {
        #[cfg(feature = "transport-xhttp")]
        if let Some(io) = Box::pin(self.connect_xhttp_transport(
            deadline,
            cancel,
            facts,
            expected_scope,
        ))
        .await?
        {
            return Ok(io);
        }
        let mut io = self
            .connect(deadline, cancel, facts, expected_scope)
            .await?;
        if let Some(plan) = &self.tcp_header {
            let fut = crate::tcp_http_header::client_exchange(&mut io, plan);
            let prefix = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
                }
                result = fut => result.map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?,
            };
            io = RawIo::Prefixed(Box::new(crate::prefixed_io::PrefixedIo { io, prefix }));
        }
        if matches!(self.security, VlessRawSecurity::Tls)
            && ({
                #[cfg(feature = "transport-ws")]
                let is_ws = self.ws.is_some();
                #[cfg(not(feature = "transport-ws"))]
                let is_ws = false;
                #[cfg(feature = "transport-httpupgrade")]
                let is_hu = self.http_upgrade.is_some();
                #[cfg(not(feature = "transport-httpupgrade"))]
                let is_hu = false;
                is_ws || is_hu
            })
            && io
                .negotiated_alpn()
                .is_some_and(|alpn| !alpn.is_empty() && alpn != b"http/1.1")
        {
            return Err(VlessRawFailure::new(
                Phase::Authentication,
                Kind::ProtocolVersion,
            ));
        }
        #[cfg(feature = "transport-legacy-http")]
        if let Some((_, plan)) = &self.legacy_http {
            return Box::pin(crate::legacy_http::connect(
                io,
                matches!(self.security, VlessRawSecurity::Tls),
                !matches!(self.security, VlessRawSecurity::Plain),
                plan,
                deadline,
                cancel,
            ))
                .await
                .map_err(|error| {
                    if crate::raw_server_async_session::is_raw_async_cancellation(&error) {
                        VlessRawFailure::new(Phase::Connect, Kind::Cancelled)
                    } else if error.kind() == io::ErrorKind::TimedOut {
                        VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                    } else {
                        VlessRawFailure::io(Phase::Connect, &error)
                    }
                });
        }
        Ok(io)
        })
        .await
        .map_err(|failure| self.record_failure(facts, failure))
    }

    #[cfg(feature = "transport-xhttp")]
    async fn connect_xhttp_transport(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<Option<RawIo>, VlessRawFailure> {
        if let Some(upload) = &self.xhttp_h2_upload {
            return Box::pin(self.connect_xhttp_h2_upload(
                upload,
                deadline,
                cancel,
                facts,
                expected_scope,
            ))
            .await
            .map(Some);
        }
        if let Some(upload) = self.xhttp_h1_packet.as_ref() {
            let (target, server) = self
                .resolve_server_or_unix_sentinel(deadline, cancel, expected_scope)
                .await?;
            let dial = crate::xhttp_h2_outbound::Dial { server, scope: target.scope(), deadline, cancel };
            return Box::pin(self.connect_h1_packet(upload, &target, &dial, facts, None))
                .await
                .map(Some);
        }
        if let Some(h1) = self.xhttp_h1.as_ref() {
            let slot = h1.admit()?;
            let (target, _) = self
                .resolve_server_or_unix_sentinel(deadline, cancel, expected_scope)
                .await?;
            if let Some(leg) = self.xhttp_download.as_ref() {
                let upload = self.connect_tcp_resolved(&target, deadline, cancel, facts).await?;
                let download = Box::pin(self.reserve_xhttp_download(leg, &target, deadline, cancel, facts)).await?;
                return Box::pin(h1.open_with_download(upload, slot, deadline, cancel, async move |session| {
                    Box::pin(download.open(session, deadline, cancel)).await
                }))
                .await
                .map(|io| Some(RawIo::XhttpH1(Box::new(io))));
            }
            let upload = self.connect_tcp_resolved(&target, deadline, cancel, facts).await?;
            let download = if h1.split() {
                Some(self.connect_tcp_resolved(&target, deadline, cancel, facts).await?)
            } else {
                None
            };
            return h1
                .open(upload, download, slot, deadline, cancel)
                .await
                .map(|io| Some(RawIo::XhttpH1(Box::new(io))));
        }
        Ok(None)
    }

    #[cfg(feature = "transport-xhttp")]
    async fn connect_xhttp_h2_upload(
        &self,
        upload: &crate::xhttp_h2_outbound::UploadPlan,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
        let h2_registry = self.xhttp_tcp_registry.as_ref().ok_or_else(missing)?;
        let (target, server) = self
            .resolve_server_or_unix_sentinel(deadline, cancel, expected_scope)
            .await?;
        let scope = target.scope();
        let packet_redial = (upload.slot_kind() == crate::xhttp_h2_outbound::SlotKind::Packet)
            .then(|| self.h2_packet_redial(h2_registry, target.clone(), cancel.clone(), Arc::clone(facts)));
        let dial = crate::xhttp_h2_outbound::Dial { server, scope, deadline, cancel };
        if self.xhttp_h1.is_some() || self.xhttp_h1_packet.is_some() {
            return Box::pin(self.connect_negotiated_xhttp(
                upload,
                h2_registry,
                &target,
                &dial,
                facts,
                packet_redial,
            ))
            .await;
        }
        let Some(leg) = self.xhttp_download.as_ref() else {
            if upload.is_duplex() {
                let slot = Box::pin(upload.pool.reserve(
                    h2_registry,
                    &dial,
                    upload.slot_kind(),
                    self.connect_tcp_resolved(&target, deadline, cancel, facts),
                ))
                .await?;
                return upload
                    .open_duplex(slot, deadline, cancel)
                    .await
                    .map(|io| RawIo::XhttpH2(Box::new(io)));
            }
            let target_ref = &target;
            let (up, down) = Box::pin(upload.pool.reserve_pair(
                h2_registry,
                &dial,
                upload.slot_kind(),
                move || -> crate::xhttp_h2_outbound::ConnectFuture<'_> {
                    Box::pin(self.connect_tcp_resolved(target_ref, deadline, cancel, facts))
                },
            ))
            .await?;
            return upload
                .open_shared(up, down, packet_redial, deadline, cancel)
                .await
                .map(|io| RawIo::XhttpH2(Box::new(io)));
        };
        let slot = Box::pin(upload.pool.reserve(
            h2_registry,
            &dial,
            upload.slot_kind(),
            self.connect_tcp_resolved(&target, deadline, cancel, facts),
        ))
        .await?;
        let download = Box::pin(self.reserve_xhttp_download(leg, &target, deadline, cancel, facts)).await?;
        Box::pin(upload.open(slot, packet_redial, deadline, cancel, async move |session| {
            Box::pin(download.open(session, deadline, cancel)).await
        }))
        .await
        .map(|io| RawIo::XhttpH2(Box::new(io)))
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn connect_h1_packet(
        &self,
        upload: &crate::xhttp_h1_packet_outbound::Client,
        target: &crate::server_resolution::ResolvedServerTarget,
        dial: &crate::xhttp_h2_outbound::Dial<'_>,
        facts: &Arc<RawSessionFacts>,
        first_h1_socket: Option<RawIo>,
    ) -> Result<RawIo, VlessRawFailure> {
        use crate::xhttp_h2_outbound::Dial;

        enum Downlink<'a> {
            Shared(RawIo),
            Independent(ReservedDownload<'a>),
        }

        let Dial { server, scope, deadline, cancel } = *dial;
        let tasks = self.xhttp_tcp_registry.as_ref().ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
        let prepare = |allow_new, mut first_socket: Option<RawIo>| async move {
            let slot = upload.reserve(server, scope, allow_new)?;
            let tcp = async {
                match first_socket.take() {
                    Some(socket) => Ok(socket),
                    None => self.connect_tcp_resolved(target, deadline, cancel, facts).await,
                }
            };
            let up = upload.prepare_upload(slot, deadline, cancel, tcp).await?;
            let down = if let Some(leg) = self.xhttp_download.as_ref() {
                drop(first_socket);
                Downlink::Independent(
                    Box::pin(self.reserve_xhttp_download(leg, target, deadline, cancel, facts)).await?,
                )
            } else {
                let socket = match first_socket {
                    Some(socket) => socket,
                    None => self.connect_tcp_resolved(target, deadline, cancel, facts).await?,
                };
                Downlink::Shared(socket)
            };
            Ok::<_, VlessRawFailure>((up, down))
        };
        let (up, down) = match Box::pin(prepare(true, first_h1_socket)).await {
            Err(error) if error.kind == Kind::Platform(PlatformNetworkError::OutboundSocketLimit) => {
                Box::pin(prepare(false, None)).await?
            }
            result => result?,
        };
        let redial = self.h1_packet_redial(tasks, target.clone(), cancel.clone(), Arc::clone(facts));
        let io = match down {
            Downlink::Shared(down) => upload.open_shared(up, down, redial, deadline, cancel).await?,
            Downlink::Independent(down) => {
                Box::pin(upload.open(up, redial, async move |session| {
                    Box::pin(down.open(session, deadline, cancel)).await
                }))
                .await?
            }
        };
        Ok(RawIo::XhttpH1Packet(Box::new(io)))
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn connect_negotiated_xhttp(
        &self,
        h2: &crate::xhttp_h2_outbound::UploadPlan,
        registry: &crate::xhttp_h2_outbound::DriverRegistry,
        target: &crate::server_resolution::ResolvedServerTarget,
        dial: &crate::xhttp_h2_outbound::Dial<'_>,
        facts: &Arc<RawSessionFacts>,
        packet_redial: Option<crate::xhttp_h2_outbound::PacketRedial>,
    ) -> Result<RawIo, VlessRawFailure> {
        use crate::xhttp_h2_outbound::{ConnectFuture, Dial, NegotiatedTcp};

        let Dial { server: _, scope: _, deadline, cancel } = *dial;
        let independent = self.xhttp_download.as_ref();
        let h1 = self.xhttp_h1.as_deref();
        let h1_slot = h1.map(crate::xhttp_h1_outbound::Client::admit);
        let split = independent.is_none() && !h2.is_duplex();
        let connect = move || -> ConnectFuture<'_> {
            Box::pin(self.connect_tcp_resolved(target, deadline, cancel, facts))
        };
        match h2.pool.negotiate(registry, dial, split, h2.slot_kind(), connect).await? {
            NegotiatedTcp::Http1(io) => {
                if let Some(h1_packet) = &self.xhttp_h1_packet {
                    return Box::pin(self.connect_h1_packet(h1_packet, target, dial, facts, Some(*io))).await;
                }
                let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
                let h1 = h1.ok_or_else(missing)?;
                let slot = h1_slot.ok_or_else(missing)??;
                let stream = if let Some(leg) = independent {
                    let download = Box::pin(self.reserve_xhttp_download(leg, target, deadline, cancel, facts)).await?;
                    Box::pin(h1.open_with_download(*io, slot, deadline, cancel, async move |session| {
                        Box::pin(download.open(session, deadline, cancel)).await
                    }))
                    .await?
                } else {
                    let download = if h1.split() { Some(connect().await?) } else { None };
                    h1.open(*io, download, slot, deadline, cancel).await?
                };
                Ok(RawIo::XhttpH1(Box::new(stream)))
            }
            NegotiatedTcp::Http2 { upload: slot, download } => {
                drop(h1_slot);
                let stream = if let Some(leg) = independent {
                    let download = Box::pin(self.reserve_xhttp_download(leg, target, deadline, cancel, facts)).await?;
                    Box::pin(h2.open(slot, packet_redial, deadline, cancel, async move |session| {
                        Box::pin(download.open(session, deadline, cancel)).await
                    }))
                    .await?
                } else if let Some(download) = download {
                    h2.open_shared(slot, download, packet_redial, deadline, cancel).await?
                } else {
                    h2.open_duplex(slot, deadline, cancel).await?
                };
                Ok(RawIo::XhttpH2(Box::new(stream)))
            }
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn reserve_xhttp_download<'a>(
        &'a self,
        leg: &'a XhttpDownloadEndpoint,
        primary: &crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &'a CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<ReservedDownload<'a>, VlessRawFailure> {
        let (target, _is_unix) = leg
            .resolve(
                primary,
                matches!(&self.server, PhysicalServer::Unix(_)),
                &leg.platform,
                deadline,
                cancel,
            )
            .await?;
        Box::pin(self.reserve_xhttp_download_at(leg, &target, deadline, cancel, facts)).await
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn connect_download_tcp(
        &self,
        leg: &XhttpDownloadEndpoint,
        target: &crate::server_resolution::ResolvedServerTarget,
        source: Option<IpAddr>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<RawIo, VlessRawFailure> {
        if let Some(PhysicalServer::Unix(path)) = &leg.separate_server {
            return connect_unix_transport_with_ctx(
                path,
                leg.unix_buffers,
                RawTransportDialContext {
                    platform: &leg.platform,
                    scope: target.scope(),
                    deadline,
                    cancel,
                    facts,
                    counters: &self.counters,
                },
                leg.reality.as_deref(),
                leg.tls.as_ref(),
            )
            .await;
        }
        if leg.separate_server.is_none()
            && let PhysicalServer::Unix(path) = &self.server
        {
            return connect_unix_transport_with_ctx(
                path,
                leg.unix_buffers,
                RawTransportDialContext {
                    platform: &leg.platform,
                    scope: target.scope(),
                    deadline,
                    cancel,
                    facts,
                    counters: &self.counters,
                },
                leg.reality.as_deref(),
                leg.tls.as_ref(),
            )
            .await;
        }
        match target {
            crate::server_resolution::ResolvedServerTarget::Socket {
                candidates, scope, ..
            } => {
                let paired: Vec<(SocketAddr, Option<IpAddr>)> = candidates
                    .iter()
                    .map(|&c| (c, source.filter(|s| s.is_ipv4() == c.is_ipv4())))
                    .collect();
                if let Some(connector) = &leg.reality {
                    connect_reality_client_io_candidates_with_ctx(
                        connector,
                        &paired,
                        RawTransportDialContext {
                            platform: &leg.platform,
                            scope: *scope,
                            deadline,
                            cancel,
                            facts,
                            counters: &self.counters,
                        },
                    )
                    .await
                } else {
                    self.connect_tcp_at_candidates(
                        &leg.platform,
                        &paired,
                        *scope,
                        (deadline, cancel),
                        facts,
                        leg.tls.as_ref(),
                    )
                    .await
                }
            }
            crate::server_resolution::ResolvedServerTarget::DetourDomain { domain, port, scope } => {
                let destination = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Tcp,
                    Host::Domain(domain.clone()),
                    *port,
                );
                connect_detour_destination_transport_with_ctx(
                    destination,
                    RawTransportDialContext {
                        platform: &leg.platform,
                        scope: *scope,
                        deadline,
                        cancel,
                        facts,
                        counters: &self.counters,
                    },
                    leg.reality.as_deref(),
                    leg.tls.as_ref(),
                )
                .await
                .map(|(io, _)| io)
            }
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn resolve_server_or_unix_sentinel(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(crate::server_resolution::ResolvedServerTarget, SocketAddr), VlessRawFailure> {
        if matches!(&self.server, PhysicalServer::Unix(_)) {
            if cancel.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            return Ok((
                crate::server_resolution::ResolvedServerTarget::single_socket(addr, expected_scope),
                addr,
            ));
        }
        let target = crate::raw_native::resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            expected_scope,
        )
        .await?;
        let pool_addr = target.pool_or_peer_socket_addr();
        Ok((target, pool_addr))
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn reserve_xhttp_download_at<'a>(
        &'a self,
        leg: &'a XhttpDownloadEndpoint,
        target: &crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &'a CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<ReservedDownload<'a>, VlessRawFailure> {
        let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
        if let Some(gate) = leg.non_tls_ech_gate.as_ref()
            && !gate.wait_check_download_async(None, deadline).await
        {
            return Err(VlessRawFailure::tls(
                Phase::Authentication,
                &io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "XHTTP download missing ECH mismatches authenticated main leg",
                ),
            ));
        }
        let remote = target.pool_or_peer_socket_addr();
        let scope = target.scope();
        let source = match target {
            crate::server_resolution::ResolvedServerTarget::Socket { addr, .. } => {
                leg.sources.for_address(addr.ip())
            }
            crate::server_resolution::ResolvedServerTarget::DetourDomain { .. } => None,
        };
        let owned_target = target.clone();
        match leg.managed.as_ref().ok_or_else(missing)? {
            DownloadCarrier::Http1(plan) => {
                let slot = plan.admit()?;
                let io = self
                    .connect_download_tcp(leg, &owned_target, source, deadline, cancel, facts)
                    .await?;
                Ok(ReservedDownload::Http1 { plan, io, slot })
            }
            DownloadCarrier::Http2(plan) => {
                let registry = self.xhttp_tcp_registry.as_ref().ok_or_else(missing)?;
                let dial = crate::xhttp_h2_outbound::Dial { server: remote, scope, deadline, cancel };
                let connect = self.connect_download_tcp(leg, &owned_target, source, deadline, cancel, facts);
                let slot = Box::pin(plan.pool.reserve(
                    registry,
                    &dial,
                    crate::xhttp_h2_outbound::SlotKind::Fixed,
                    connect,
                ))
                .await?;
                Ok(ReservedDownload::Http2 { plan, slot })
            }
            DownloadCarrier::Negotiated { h1, h2 } => {
                use crate::xhttp_h2_outbound::{ConnectFuture, Dial, NegotiatedTcp};
                let h1_slot = h1.admit();
                let registry = self.xhttp_tcp_registry.as_ref().ok_or_else(missing)?;
                let dial = Dial { server: remote, scope, deadline, cancel };
                let connect_target = owned_target.clone();
                let connect = move || -> ConnectFuture<'_> {
                    let target_c = connect_target.clone();
                    Box::pin(async move {
                        self.connect_download_tcp(leg, &target_c, source, deadline, cancel, facts)
                            .await
                    })
                };
                match Box::pin(h2.pool.negotiate(
                    registry, &dial, false, crate::xhttp_h2_outbound::SlotKind::Fixed, connect,
                )).await? {
                    NegotiatedTcp::Http1(io) => Ok(ReservedDownload::Http1 { plan: h1, io: *io, slot: h1_slot? }),
                    NegotiatedTcp::Http2 { upload: slot, download: None } => Ok(ReservedDownload::Http2 { plan: h2, slot }),
                    NegotiatedTcp::Http2 { download: Some(_), .. } => Err(missing()),
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            DownloadCarrier::Http3(plan) => {
                let registry = self.quic_registry.as_ref().ok_or_else(missing)?;
                let candidates = match target {
                    crate::server_resolution::ResolvedServerTarget::Socket {
                        candidates, ..
                    } => candidates
                        .iter()
                        .map(|&addr| crate::vless_quic::client::DialCandidate {
                            remote: addr,
                            source: leg.sources.for_address(addr.ip()),
                        })
                        .collect(),
                    crate::server_resolution::ResolvedServerTarget::DetourDomain { .. } => {
                        Vec::new()
                    }
                };
                let dial = crate::vless_quic::client::Dial {
                    platform: &leg.platform,
                    remote,
                    detour_domain: target.detour_domain(),
                    source,
                    deadline,
                    cancel,
                    scope,
                };
                Ok(ReservedDownload::Http3 {
                    plan,
                    registry,
                    dial,
                    candidates,
                })
            }
        }
    }

    /// Resolves and connects the underlying physical carrier (Unix, QUIC, mKCP, or TCP+TLS/REALITY).
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if resolution, dialing, or security authentication fails.
    pub async fn connect(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        Box::pin(async move {
        if let PhysicalServer::Unix(path) = &self.server {
            return self
                .connect_unix(path, deadline, cancel, facts, expected_scope)
                .await;
        }
        let target = crate::raw_native::resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            expected_scope,
        )
        .await?;
        self.connect_resolved(target, deadline, cancel, facts).await
        })
        .await
        .map_err(|failure| self.record_failure(facts, failure))
    }

    pub(super) async fn connect_unix(
        &self,
        path: &str,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        connect_unix_transport_with_ctx(
            path,
            self.unix_buffers,
            RawTransportDialContext {
                platform: &self.platform,
                scope: expected_scope,
                deadline,
                cancel,
                facts,
                counters: &self.counters,
            },
            self.reality.as_deref(),
            self.tls.as_ref(),
        )
        .await
    }

    /// Opens a native Trojan UDP carrier stream over the configured transport.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the endpoint is not UDP-capable Trojan or if carrier establishment fails.
    #[cfg(feature = "tun-tcp")]
    pub async fn open_trojan_udp_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeTrojanUdpCarrierReady, VlessRawFailure> {
        self.establish_trojan_udp(deadline, cancel, Arc::clone(&facts), expected_scope)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }

    #[cfg(feature = "tun-tcp")]
    async fn establish_trojan_udp(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeTrojanUdpCarrierReady, VlessRawFailure> {
        let Some(trojan) = self.trojan_native() else {
            return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Internal)));
        };
        if !trojan.udp_relay || trojan.flow == VlessFlow::Vision {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
        }
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|s| {
            s.security = Some(self.security);
            s.body_mode = Some(crate::vless_raw_state::VlessRawBodyMode::Plain);
        });
        #[cfg(feature = "transport-ws")]
        let (mut io, admission, maintenance) = self
            .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await?;
        #[cfg(not(feature = "transport-ws"))]
        let (mut io, admission) = self
            .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await?;
        #[cfg(feature = "transport-ws")]
        let establishment_maintenance = maintenance.clone();
        let outer_facts = Arc::clone(&facts);
        let establish = async move {
            #[cfg(feature = "transport-httpupgrade")]
            if self.http_upgrade.is_some() {
                let upgrade = self.upgrade_http(&mut io, &[], &facts);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled))),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline))),
                    result = upgrade => { result.map_err(|e| facts.fail(e))?; }
                }
            }
            if let Some(ss) = &trojan.shadowsocks {
                io.wrap_shadowsocks(ss).map_err(|error| {
                    facts.fail(VlessRawFailure::io(Phase::RequestHeader, &error))
                })?;
            }
            Ok(NativeTrojanUdpCarrierReady {
                io,
                authentication: trojan.password_sha224_hex,
                #[cfg(feature = "transport-ws")]
                maintenance,
            })
        };
        #[cfg(feature = "transport-ws")]
        let ready = if let Some(maintenance) = establishment_maintenance {
            tokio::pin!(establish, maintenance);
            tokio::select! {
                biased;
                result = &mut establish => result,
                () = &mut maintenance => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
            }
        } else {
            establish.await
        }?;
        #[cfg(not(feature = "transport-ws"))]
        let ready = establish.await?;
        admission.commit().map_err(|error| {
            outer_facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            ))
        })?;
        Ok(ready)
    }

    /// Opens a native Shadowsocks multiplexed carrier stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the endpoint is not TCP-capable Shadowsocks or if carrier establishment fails.
    pub async fn open_shadowsocks_mux_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(tokio::io::DuplexStream, Option<crate::sing_mux::BrutalTcpHandle>), VlessRawFailure> {
        self.establish_shadowsocks_mux(deadline, cancel, Arc::clone(&facts), expected_scope)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }

    async fn establish_shadowsocks_mux(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(tokio::io::DuplexStream, Option<crate::sing_mux::BrutalTcpHandle>), VlessRawFailure> {
        let Some(ss) = self.shadowsocks_native() else {
            return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Internal)));
        };
        if !ss.plan.tcp_relay() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
        }
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|s| {
            s.security = Some(self.security);
            s.body_mode = Some(crate::vless_raw_state::VlessRawBodyMode::Plain);
        });
        #[cfg(feature = "transport-ws")]
        let (mut io, admission, maintenance) = self
            .establish_mux_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await?;
        #[cfg(not(feature = "transport-ws"))]
        let (mut io, admission) = self
            .establish_mux_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await?;
        let brutal_tcp = io.take_brutal_tcp();
        #[cfg(feature = "transport-ws")]
        let establishment_maintenance = maintenance.clone();
        let establish = async move {
            #[cfg(feature = "transport-httpupgrade")]
            if self.http_upgrade.is_some() {
                let upgrade = self.upgrade_http(&mut io, &[], &facts);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)));
                    }
                    () = tokio::time::sleep_until(deadline.into()) => {
                        return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)));
                    }
                    result = upgrade => {
                        result.map_err(|e| facts.fail(e))?;
                    }
                }
            }
            crate::shadowsocks_outbound::open_shadowsocks_mux_carrier(
                io,
                admission,
                &ss.plan,
                Arc::clone(&ss.response_bloom),
                self.ntp_clock.clone(),
                deadline,
                cancel,
            )
            .await
        };
        #[cfg(feature = "transport-ws")]
        let duplex = if let Some(maintenance) = establishment_maintenance {
            tokio::pin!(establish, maintenance);
            tokio::select! {
                biased;
                result = &mut establish => result,
                () = &mut maintenance => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
            }
        } else {
            establish.await
        }?;
        #[cfg(not(feature = "transport-ws"))]
        let duplex = establish.await?;
        Ok((duplex, brutal_tcp))
    }

    /// Opens a native Shadowsocks UDP session (native UDP socket or UDP-over-TCP carrier).
    ///
    /// # Errors
    /// Returns a [`crate::tun_udp_outbound::TunUdpError`] if Shadowsocks UDP relay is disabled or dialing/setup fails.
    #[cfg(feature = "tun-tcp")]
    pub async fn open_shadowsocks_udp_session(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeShadowsocksUdpReady, crate::tun_udp_outbound::TunUdpError> {
        use crate::tun_udp_outbound::TunUdpError;
        let Some(ss) = self.shadowsocks_native() else {
            return Err(TunUdpError::Unsupported);
        };
        if !ss.plan.udp_relay() {
            return Err(TunUdpError::Unsupported);
        }
        if ss.plan.udp_encoding() == weneed_config_adapter::ShadowsocksUdpEncoding::Native {
            return self
                .open_shadowsocks_native_udp_session(ss, target, deadline, cancel, expected_scope)
                .await;
        }
        let facts = Arc::new(RawSessionFacts::new());
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|s| {
            s.security = Some(self.security);
            s.body_mode = Some(crate::vless_raw_state::VlessRawBodyMode::Plain);
        });
        let map_fail = |error: VlessRawFailure| match error.kind {
            Kind::Cancelled => TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled),
            Kind::Deadline => TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
            Kind::Platform(err) => TunUdpError::Platform(err),
            _ => TunUdpError::Wire,
        };
        #[cfg(feature = "transport-ws")]
        let (io, admission, maintenance) = self
            .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await
            .map_err(map_fail)?;
        #[cfg(not(feature = "transport-ws"))]
        let (io, admission) = self
            .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await
            .map_err(map_fail)?;
        #[cfg(feature = "transport-httpupgrade")]
        let mut io = io;
        let lease = io.network_lease().cloned();
        #[cfg(feature = "transport-mkcp")]
        let mkcp_peer_close = io.mkcp_peer_close();
        #[cfg(feature = "transport-httpupgrade")]
        if self.http_upgrade.is_some() {
            let upgrade = self.upgrade_http(&mut io, &[], &facts);
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled));
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Err(TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded));
                }
                result = upgrade => {
                    result.map_err(map_fail)?;
                }
            }
        }
        let (reader, writer) = crate::shadowsocks_outbound::open_uot_udp_pair(
            io,
            admission,
            &ss.plan,
            target,
            Arc::clone(&ss.response_bloom),
            self.ntp_clock.clone(),
            deadline,
            cancel,
            #[cfg(feature = "transport-ws")]
            maintenance,
        )
        .await?;
        Ok(NativeShadowsocksUdpReady {
            reader,
            writer,
            lease,
            #[cfg(feature = "transport-mkcp")]
            mkcp_peer_close,
        })
    }

    #[cfg(feature = "tun-tcp")]
    fn open_shadowsocks_direct_udp_candidates(
        &self,
        ss: &NativeShadowsocksOutboundState,
        candidates: &[SocketAddr],
        scope: Option<crate::ResolverScope>,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<NativeShadowsocksUdpReady, crate::tun_udp_outbound::TunUdpError> {
        use std::collections::VecDeque;

        use crate::tun_udp_outbound::TunUdpError;
        let ip_strategy = self.platform.outbound_dial().and_then(|c| c.ip_strategy);
        let ordered =
            crate::dial_failover::select_failover_socket_addrs_with_strategy(candidates, ip_strategy);
        if ordered.is_empty() {
            return Err(TunUdpError::Io(std::io::ErrorKind::HostUnreachable));
        }
        let total = ordered.len();
        let mut last_err = None;
        for (idx, &server) in ordered.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(TunUdpError::Dispatch(
                    crate::TcpDispatchError::DeadlineExceeded,
                ));
            }
            let source = self.dial_source(server);
            match self.platform.connect_udp_with_lease(
                PlatformNetworkPurpose::FreedomUdp,
                server,
                source,
                deadline,
                cancel,
                scope,
            ) {
                Ok(socket) => {
                    let remaining: VecDeque<(SocketAddr, Option<IpAddr>)> = ordered
                        .get(idx + 1..)
                        .unwrap_or_default()
                        .iter()
                        .copied()
                        .map(|cand| (cand, self.dial_source(cand)))
                        .collect();
                    let failover = (!remaining.is_empty()).then(|| {
                        crate::shadowsocks_outbound::ShadowsocksNativeUdpFailover {
                            platform: self.platform.clone(),
                            remaining,
                            scope,
                            cancel: cancel.clone(),
                        }
                    });
                    let lease = Some(socket.lease().clone());
                    let (reader, writer) =
                        crate::shadowsocks_outbound::build_native_udp_pair_with_failover(
                            socket,
                            failover,
                            &ss.plan,
                            target.clone(),
                            Arc::clone(&ss.response_bloom),
                            self.ntp_clock.clone(),
                        )?;
                    return Ok(NativeShadowsocksUdpReady {
                        reader,
                        writer,
                        lease,
                        #[cfg(feature = "transport-mkcp")]
                        mkcp_peer_close: None,
                    });
                }
                Err(err) => {
                    if crate::dial_failover::is_local_unreachable_platform_error(&err)
                        && idx + 1 < total
                    {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(TunUdpError::Platform(err));
                }
            }
        }
        Err(last_err.map_or(
            TunUdpError::Io(std::io::ErrorKind::HostUnreachable),
            TunUdpError::Platform,
        ))
    }

    #[cfg(feature = "tun-tcp")]
    async fn open_shadowsocks_native_udp_session(
        &self,
        ss: &NativeShadowsocksOutboundState,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeShadowsocksUdpReady, crate::tun_udp_outbound::TunUdpError> {
        use crate::tun_udp_outbound::TunUdpError;
        if matches!(&self.server, PhysicalServer::Unix(_)) {
            return Err(TunUdpError::Unsupported);
        }
        let resolved = crate::raw_native::resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            expected_scope,
        )
        .await
        .map_err(|error| match error.kind {
            Kind::Cancelled => TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled),
            Kind::Deadline => TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
            Kind::Platform(err) => TunUdpError::Platform(err),
            _ => TunUdpError::Wire,
        })?;
        if let Some(detour) = self.platform.detour_dialer() {
            return self
                .open_shadowsocks_detour_udp(&detour, ss, &resolved, target, deadline, cancel)
                .await;
        }
        let crate::server_resolution::ResolvedServerTarget::Socket {
            candidates, scope, ..
        } = resolved
        else {
            return Err(TunUdpError::Dispatch(crate::TcpDispatchError::RouteRejected));
        };
        self.open_shadowsocks_direct_udp_candidates(
            ss,
            &candidates,
            scope,
            target,
            deadline,
            cancel,
        )
    }

    #[cfg(feature = "tun-tcp")]
    async fn open_shadowsocks_detour_udp_candidates(
        &self,
        detour: &crate::dial_detour::DetourDialer,
        ss: &NativeShadowsocksOutboundState,
        candidates: &[SocketAddr],
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<NativeShadowsocksUdpReady, crate::tun_udp_outbound::TunUdpError> {
        use std::collections::VecDeque;

        use crate::tun_udp_outbound::TunUdpError;
        let ip_strategy = self.platform.outbound_dial().and_then(|c| c.ip_strategy);
        let ordered =
            crate::dial_failover::select_failover_socket_addrs_with_strategy(candidates, ip_strategy);
        if ordered.is_empty() {
            return Err(TunUdpError::Io(std::io::ErrorKind::HostUnreachable));
        }
        let total = ordered.len();
        let mut last_err = None;
        for (idx, &addr) in ordered.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(TunUdpError::Dispatch(
                    crate::TcpDispatchError::DeadlineExceeded,
                ));
            }
            let udp_dest = Destination::new(
                weneed_routing_core::Network::Udp,
                Host::Ip(addr.ip().to_canonical()),
                addr.port(),
            );
            match detour.open_udp(udp_dest, deadline, cancel.clone()).await {
                Ok(open) => {
                    let Some(conn) = open.connection else {
                        return Err(TunUdpError::Dispatch(crate::TcpDispatchError::RouteRejected));
                    };
                    let remaining: VecDeque<SocketAddr> = ordered
                        .get(idx + 1..)
                        .unwrap_or_default()
                        .iter()
                        .copied()
                        .collect();
                    let failover = (!remaining.is_empty()).then(|| {
                        crate::shadowsocks_outbound::ShadowsocksDetourUdpFailover {
                            detour: detour.clone(),
                            remaining,
                            cancel: cancel.clone(),
                        }
                    });
                    let lease = conn.lease();
                    let (det_reader, det_writer) = conn.split();
                    let (reader, writer) =
                        crate::shadowsocks_outbound::build_detour_native_udp_pair_with_failover(
                            det_reader,
                            det_writer,
                            open.stream,
                            failover,
                            &ss.plan,
                            target.clone(),
                            Arc::clone(&ss.response_bloom),
                            self.ntp_clock.clone(),
                        )?;
                    return Ok(NativeShadowsocksUdpReady {
                        reader,
                        writer,
                        lease,
                        #[cfg(feature = "transport-mkcp")]
                        mkcp_peer_close: None,
                    });
                }
                Err(err) => {
                    if crate::dial_failover::is_local_unreachable_platform_error(&err)
                        && idx + 1 < total
                    {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(TunUdpError::Platform(err));
                }
            }
        }
        Err(last_err.map_or(
            TunUdpError::Io(std::io::ErrorKind::HostUnreachable),
            TunUdpError::Platform,
        ))
    }

    #[cfg(feature = "tun-tcp")]
    async fn open_shadowsocks_detour_udp(
        &self,
        detour: &crate::dial_detour::DetourDialer,
        ss: &NativeShadowsocksOutboundState,
        resolved: &crate::server_resolution::ResolvedServerTarget,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<NativeShadowsocksUdpReady, crate::tun_udp_outbound::TunUdpError> {
        use crate::tun_udp_outbound::TunUdpError;
        match resolved {
            crate::server_resolution::ResolvedServerTarget::DetourDomain {
                domain, port, ..
            } => {
                let udp_dest = Destination::new(
                    weneed_routing_core::Network::Udp,
                    Host::Domain(domain.clone()),
                    *port,
                );
                let open = detour
                    .open_udp(udp_dest, deadline, cancel.clone())
                    .await
                    .map_err(TunUdpError::Platform)?;
                let Some(conn) = open.connection else {
                    return Err(TunUdpError::Dispatch(crate::TcpDispatchError::RouteRejected));
                };
                let lease = conn.lease();
                let (det_reader, det_writer) = conn.split();
                let (reader, writer) = crate::shadowsocks_outbound::build_detour_native_udp_pair(
                    det_reader,
                    det_writer,
                    open.stream,
                    &ss.plan,
                    target.clone(),
                    Arc::clone(&ss.response_bloom),
                    self.ntp_clock.clone(),
                )?;
                Ok(NativeShadowsocksUdpReady {
                    reader,
                    writer,
                    lease,
                    #[cfg(feature = "transport-mkcp")]
                    mkcp_peer_close: None,
                })
            }
            crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. } => {
                self.open_shadowsocks_detour_udp_candidates(
                    detour,
                    ss,
                    candidates,
                    target,
                    deadline,
                    cancel,
                )
                .await
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one scoped physical/TLS publication transaction"
    )]
    pub(super) async fn connect_resolved(
        &self,
        target: crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<RawIo, VlessRawFailure> {
        Box::pin(async move {
        #[cfg(any(feature = "transport-xhttp-h3", feature = "transport-quic"))]
        let server = target.pool_or_peer_socket_addr();
        #[cfg(any(feature = "transport-xhttp-h3", feature = "transport-quic"))]
        let scope = target.scope();
        #[cfg(any(feature = "transport-xhttp-h3", feature = "transport-quic"))]
        let source = self.dial_source_target(&target);
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(xhttp) = &self.xhttp_h3 {
            use crate::vless_quic::client::{Dial, DialCandidate};
            let registry = self.quic_registry.as_ref()
                .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
            let candidates = match &target {
                crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. } => {
                    candidates
                        .iter()
                        .map(|&addr| DialCandidate {
                            remote: addr,
                            source: self.dial_source(addr),
                        })
                        .collect()
                }
                crate::server_resolution::ResolvedServerTarget::DetourDomain { .. } => Vec::new(),
            };
            let mut dial = Dial {
                platform: &self.platform,
                remote: server,
                detour_domain: target.detour_domain(),
                source,
                deadline,
                cancel,
                scope,
            };
            let download_dial = if let Some(leg) = self.xhttp_download.as_ref() {
                let (dl_target, _is_unix) = leg
                    .resolve(
                        &target,
                        matches!(&self.server, PhysicalServer::Unix(_)),
                        &self.platform,
                        deadline,
                        cancel,
                    )
                    .await?;
                dial.scope = dl_target.scope();
                if matches!(leg.managed.as_ref(), Some(DownloadCarrier::Http3(_))) {
                    Some(Box::pin(self.reserve_xhttp_download_at(leg, &dl_target, deadline, cancel, facts)).await?)
                } else {
                    Some(ReservedDownload::DeferredTcp {
                        endpoint: self,
                        leg,
                        target: dl_target,
                        facts: Arc::clone(facts),
                    })
                }
            } else {
                None
            };
            let (io, lease) =
                Box::pin(xhttp.dial_candidates(registry, &dial, &candidates, download_dial))
                    .await?;
            facts.update(|state| {
                state.authenticated_at = Some(Instant::now());
                state.tcp_or_tls_ready_at = state.authenticated_at;
                state.negotiated_alpn_escaped = Some("h3".to_owned());
                state.negotiated_tls_version = Some(u16::from(rustls::ProtocolVersion::TLSv1_3));
            });
            return Ok(RawIo::with_network_lease(RawIo::XhttpH3(Box::new(io)), lease));
        }
        #[cfg(feature = "transport-quic")]
        if let Some(quic) = &self.quic {
            let registry = self.quic_registry.as_ref()
                .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
            let candidates = match &target {
                crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. } => {
                    candidates
                        .iter()
                        .map(|&addr| crate::vless_quic::client::DialCandidate {
                            remote: addr,
                            source: self.dial_source(addr),
                        })
                        .collect()
                }
                crate::server_resolution::ResolvedServerTarget::DetourDomain { .. } => Vec::new(),
            };
            let established = Box::pin(quic.dial_candidates(
                registry,
                &crate::vless_quic::client::Dial {
                    platform: &self.platform,
                    remote: server,
                    detour_domain: target.detour_domain(),
                    source,
                    deadline,
                    cancel,
                    scope,
                },
                &candidates,
            ))
            .await?;
            if let Some(guard) = established.tls_guard {
                facts.set_tls_session_guard(guard);
            }
            facts.update(|state| {
                state.authenticated_at = Some(Instant::now());
                state.tcp_or_tls_ready_at = state.authenticated_at;
                state.negotiated_alpn_escaped = established.alpn;
                state.negotiated_tls_version = Some(u16::from(rustls::ProtocolVersion::TLSv1_3));
            });
            return Ok(RawIo::with_network_lease(RawIo::Quic(established.stream), established.lease));
        }
        #[cfg(feature = "transport-mkcp")]
        if let Some(options) = &self.mkcp {
            let sources = MkcpDialSources::new(self.legacy_source, self.native_sources);
            let owner = self.mkcp_driver.as_ref()
                .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
            if let Some(tls) = &self.tls {
                return tls
                    .authenticate_mkcp_with_sources(
                        &self.platform,
                        &target,
                        sources,
                        options,
                        owner,
                        super::tls_client::TlsHandshakeContext {
                            deadline,
                            cancel,
                            facts,
                            counters: &self.counters,
                        },
                    )
                    .await;
            }
            let (io, lease) = dial_mkcp_target_with_sources(
                &self.platform,
                &target,
                sources,
                options,
                owner,
                deadline,
                cancel,
            )
            .await?;
            return Ok(RawIo::with_network_lease(RawIo::Mkcp(io), lease));
        }
        self.connect_tcp_resolved(&target, deadline, cancel, facts).await
        })
        .await
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) fn h1_packet_redial(
        &self,
        tasks: &Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>,
        target: crate::server_resolution::ResolvedServerTarget,
        cancel: CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> crate::xhttp_h1_packet_outbound::Redial {
        let mut endpoint = self.clone();
        endpoint.xhttp_tcp_registry = None;
        crate::xhttp_h1_packet_outbound::Redial::new(tasks, Arc::new(move |deadline| {
            let endpoint = endpoint.clone();
            let target = target.clone();
            let cancel = cancel.clone();
            let facts = Arc::clone(&facts);
            Box::pin(async move {
                endpoint.connect_tcp_resolved(&target, deadline, &cancel, &facts).await
            })
        }))
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) fn h2_packet_redial(
        &self,
        registry: &Arc<crate::xhttp_h2_outbound::DriverRegistry>,
        target: crate::server_resolution::ResolvedServerTarget,
        cancel: CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> crate::xhttp_h2_outbound::PacketRedial {
        let mut endpoint = self.clone();
        endpoint.xhttp_tcp_registry = None;
        let drivers = Arc::downgrade(registry);
        crate::xhttp_h2_outbound::PacketRedial::new(registry, Arc::new(move |deadline| {
            let endpoint = endpoint.clone();
            let target = target.clone();
            let cancel = cancel.clone();
            let facts = Arc::clone(&facts);
            let drivers = drivers.clone();
            Box::pin(async move {
                let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
                let upload = endpoint.xhttp_h2_upload.as_ref().ok_or_else(missing)?;
                let registry = drivers.upgrade().ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Cancelled))?;
                let server = target.pool_or_peer_socket_addr();
                let scope = target.scope();
                let dial = crate::xhttp_h2_outbound::Dial { server, scope, deadline, cancel: &cancel };
                let connect = Box::pin(endpoint.connect_tcp_resolved(&target, deadline, &cancel, &facts));
                upload.pool.rotate_packet(&registry, &dial, connect).await
            })
        }))
    }

    pub(super) fn dial_source(&self, server: SocketAddr) -> Option<IpAddr> {
        self.legacy_source.or_else(|| self.native_sources.for_address(server.ip()))
    }

    #[cfg(any(feature = "transport-xhttp-h3", feature = "transport-quic"))]
    pub(super) fn dial_source_target(&self, target: &crate::server_resolution::ResolvedServerTarget) -> Option<IpAddr> {
        match target {
            crate::server_resolution::ResolvedServerTarget::Socket { addr, .. } => self.dial_source(*addr),
            crate::server_resolution::ResolvedServerTarget::DetourDomain { .. } => None,
        }
    }

    pub(super) async fn connect_tcp_resolved(
        &self,
        target: &crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<RawIo, VlessRawFailure> {
        Box::pin(async move {
        if let PhysicalServer::Unix(path) = &self.server {
            return self.connect_unix(path, deadline, cancel, facts, target.scope()).await;
        }
        match target {
            crate::server_resolution::ResolvedServerTarget::Socket {
                candidates, scope, ..
            } => {
                let paired: Vec<(SocketAddr, Option<IpAddr>)> = candidates
                    .iter()
                    .map(|&c| (c, self.dial_source(c)))
                    .collect();
                if let Some(connector) = &self.reality {
                    connect_reality_client_io_candidates_with_ctx(
                        connector,
                        &paired,
                        RawTransportDialContext {
                            platform: &self.platform,
                            scope: *scope,
                            deadline,
                            cancel,
                            facts,
                            counters: &self.counters,
                        },
                    )
                    .await
                } else {
                    self.connect_tcp_at_candidates(
                        &self.platform,
                        &paired,
                        *scope,
                        (deadline, cancel),
                        facts,
                        self.tls.as_ref(),
                    )
                    .await
                }
            }
            crate::server_resolution::ResolvedServerTarget::DetourDomain { domain, port, scope } => {
                let destination = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Tcp,
                    Host::Domain(domain.clone()),
                    *port,
                );
                connect_detour_destination_transport_with_ctx(
                    destination,
                    RawTransportDialContext {
                        platform: &self.platform,
                        scope: *scope,
                        deadline,
                        cancel,
                        facts,
                        counters: &self.counters,
                    },
                    self.reality.as_deref(),
                    self.tls.as_ref(),
                )
                .await
                .map(|(io, _)| io)
            }
        }
        })
        .await
    }

    pub(super) async fn connect_tcp_at_candidates(
        &self,
        platform: &PlatformNetwork,
        candidates: &[(SocketAddr, Option<IpAddr>)],
        scope: Option<crate::ResolverScope>,
        (deadline, cancel): (Instant, &CancellationToken),
        facts: &Arc<RawSessionFacts>,
        tls: Option<&PreparedTlsClient>,
    ) -> Result<RawIo, VlessRawFailure> {
        let purpose = self.tcp_purpose();
        if let Some(tls) = tls {
            let (io, lease, reservation, _) = Box::pin(tls.connect_and_authenticate_candidates_with_ctx(
                platform,
                purpose,
                candidates,
                scope,
                TlsHandshakeContext {
                    deadline,
                    cancel,
                    facts,
                    counters: &self.counters,
                },
            ))
            .await?;
            Ok(RawIo::with_tcp_socket(io, lease, reservation))
        } else {
            let anti_dpi = platform.effective_tcp_anti_dpi(false, None, None);
            let (socket, lease, reservation) =
                crate::raw_native::connect_plain_tcp_platform_candidates(
                    platform,
                    purpose,
                    candidates,
                    deadline,
                    scope,
                    cancel,
                    facts,
                    anti_dpi.is_some(),
                )
                .await?;
            facts.update(|s| s.tcp_or_tls_ready_at = s.tcp_connected_at);
            Ok(RawIo::with_tcp_socket(
                RawIo::from_platform_tcp(socket, anti_dpi),
                lease,
                reservation,
            ))
        }
    }

    pub(super) async fn send_plain_request(
        &self,
        io: &mut OwnedRawIo,
        header: &[u8],
        facts: &RawSessionFacts,
    ) -> Result<(), VlessRawFailure> {
        #[cfg(feature = "transport-httpupgrade")]
        let offset = self.upgrade_http(io, header, facts).await?;
        #[cfg(not(feature = "transport-httpupgrade"))]
        let offset = 0;
        send_header_from(io, header, offset, facts, &self.counters).await
    }

    #[cfg(all(feature = "transport-httpupgrade", feature = "tun-tcp"))]
    #[must_use]
    pub fn http_upgrade_client(&self) -> Option<&crate::http_upgrade::Client> {
        self.http_upgrade.as_ref()
    }

    /// Executes the `HTTPUpgrade` client exchange if configured on this endpoint.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the upgrade handshake IO fails.
    #[cfg(feature = "transport-httpupgrade")]
    pub async fn upgrade_http(
        &self,
        io: &mut OwnedRawIo,
        header: &[u8],
        facts: &RawSessionFacts,
    ) -> Result<usize, VlessRawFailure> {
        let Some(client) = &self.http_upgrade else {
            return Ok(0);
        };
        // HTTPUpgrade is not a pure-TCP Vision bypass carrier; revoke any
        // outer TLS/REALITY direct handle extracted before the upgrade.
        io.clear_direct_control();
        if !header.is_empty() && (client.plan.fast_open() || client.plan.early_data().is_some()) {
            facts.update(|s| {
                s.carrier_write_observed = true;
                s.request_header_uncertain_bytes = Some(header.len());
            });
        }
        let (sent, prefix) = client
            .exchange(io, header)
            .await
            .map_err(|error| self.record_failure(facts, request_io_failure(facts, &error)))?;
        io.http_upgrade_prefix = prefix;
        facts.update(|s| {
            s.request_header_accepted_bytes = sent;
            s.request_header_uncertain_bytes = None;
        });
        Ok(sent)
    }
}

#[cfg(all(test, feature = "tun-tcp"))]
#[path = "../unit_tests/shadowsocks_udp_dial_failover_tests.rs"]
mod shadowsocks_native_udp_failover_tests;
