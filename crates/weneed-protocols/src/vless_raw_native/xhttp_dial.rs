// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission and negotiation of XHTTP sessions. Physical reconnects retain
//! the relevant dial plan and upload pool, never the application endpoint.

use super::physical::PhysicalDial;
use super::xhttp_download::{ReservedDownload, XhttpDownloadEndpoint};
use super::xhttp_plan::{H1, Upload, XhttpPlan};
use crate::PlatformNetworkError;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;

pub(super) struct XhttpDial<'a> {
    pub(super) dial: &'a Arc<PhysicalDial>,
    pub(super) plan: &'a XhttpPlan,
}

impl XhttpDial<'_> {
    pub(super) async fn connect(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        match &self.plan.upload {
            Upload::Http2 { plan, fallback } => {
                Box::pin(self.connect_xhttp_h2_upload(
                    plan,
                    fallback.as_ref(),
                    deadline,
                    cancel,
                    facts,
                    expected_scope,
                ))
                .await
            }
            Upload::Http1(H1::Packet(upload)) => {
                let (target, server) = self
                    .resolve_server(deadline, cancel, expected_scope)
                    .await?;
                let dial = crate::xhttp_h2_outbound::Dial {
                    server,
                    scope: target.scope(),
                    deadline,
                    cancel,
                };
                Box::pin(self.connect_h1_packet(upload, &target, &dial, facts, None)).await
            }
            Upload::Http1(H1::Stream(h1)) => {
                let slot = h1.admit()?;
                slot.observe_parent(facts);
                let (target, _) = self
                    .resolve_server(deadline, cancel, expected_scope)
                    .await?;
                if let Some(leg) = self.plan.download.as_ref() {
                    let upload = self
                        .dial
                        .connect_resolved(&target, deadline, cancel, facts)
                        .await?;
                    let download = Box::pin(
                        self.reserve_xhttp_download(leg, &target, deadline, cancel, facts),
                    )
                    .await?;
                    return Box::pin(h1.open_with_download(
                        upload,
                        slot,
                        deadline,
                        cancel,
                        async move |session| {
                            Box::pin(download.open(session, deadline, cancel)).await
                        },
                    ))
                    .await
                    .map(|io| RawIo::XhttpH1(Box::new(io)));
                }
                let upload = self
                    .dial
                    .connect_resolved(&target, deadline, cancel, facts)
                    .await?;
                let download = if h1.split() {
                    Some(
                        self.dial
                            .connect_resolved(&target, deadline, cancel, facts)
                            .await?,
                    )
                } else {
                    None
                };
                h1.open(upload, download, slot, deadline, cancel)
                    .await
                    .map(|io| RawIo::XhttpH1(Box::new(io)))
            }
            #[cfg(feature = "transport-xhttp-h3")]
            Upload::Http3(plan) => {
                Box::pin(self.connect_h3(plan, deadline, cancel, facts, expected_scope)).await
            }
        }
    }

    async fn connect_xhttp_h2_upload(
        &self,
        upload: &Arc<crate::xhttp_h2_outbound::UploadPlan>,
        fallback: Option<&H1>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
        let h2_registry = self.plan.tcp.as_ref().ok_or_else(missing)?;
        let (target, server) = self
            .resolve_server(deadline, cancel, expected_scope)
            .await?;
        let scope = target.scope();
        let packet_redial = (upload.slot_kind() == crate::xhttp_h2_outbound::SlotKind::Packet)
            .then(|| {
                self.h2_packet_redial(
                    upload,
                    h2_registry,
                    target.clone(),
                    cancel.clone(),
                    Arc::clone(facts),
                )
            });
        let dial = crate::xhttp_h2_outbound::Dial {
            server,
            scope,
            deadline,
            cancel,
        };
        if let Some(h1) = fallback {
            return Box::pin(self.connect_negotiated_xhttp(
                upload,
                h1,
                &target,
                &dial,
                facts,
                packet_redial,
            ))
            .await;
        }
        let Some(leg) = self.plan.download.as_ref() else {
            if upload.is_duplex() {
                let slot = Box::pin(upload.pool.reserve(
                    h2_registry,
                    &dial,
                    upload.slot_kind(),
                    self.dial.connect_resolved(&target, deadline, cancel, facts),
                ))
                .await?;
                slot.observe_parents(facts, None);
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
                    Box::pin(
                        self.dial
                            .connect_resolved(target_ref, deadline, cancel, facts),
                    )
                },
            ))
            .await?;
            up.observe_parents(facts, Some(&down));
            return upload
                .open_shared(up, down, packet_redial, deadline, cancel)
                .await
                .map(|io| RawIo::XhttpH2(Box::new(io)));
        };
        let slot = Box::pin(upload.pool.reserve(
            h2_registry,
            &dial,
            upload.slot_kind(),
            self.dial.connect_resolved(&target, deadline, cancel, facts),
        ))
        .await?;
        let download =
            Box::pin(self.reserve_xhttp_download(leg, &target, deadline, cancel, facts)).await?;
        slot.observe_parents(facts, None);
        let dedicated = matches!(&download, ReservedDownload::Http1 { .. });
        let mut stream = Box::pin(upload.open(
            slot,
            packet_redial,
            deadline,
            cancel,
            async move |session| Box::pin(download.open(session, deadline, cancel)).await,
        ))
        .await?;
        stream.session.dedicated_h1 = dedicated;
        Ok(RawIo::XhttpH2(Box::new(stream)))
    }

    async fn connect_h1_packet(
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

        let Dial {
            server,
            scope,
            deadline,
            cancel,
        } = *dial;
        let tasks = self
            .plan
            .tcp
            .as_ref()
            .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
        let prepare = |allow_new, mut first_socket: Option<RawIo>| async move {
            let slot = upload.reserve(server, scope, allow_new, tasks)?;
            let tcp = async {
                match first_socket.take() {
                    Some(socket) => Ok(socket),
                    None => {
                        Box::pin(self.dial.connect_resolved(target, deadline, cancel, facts)).await
                    }
                }
            };
            let up = upload.prepare_upload(slot, deadline, cancel, tcp).await?;
            let down = if let Some(leg) = self.plan.download.as_ref() {
                drop(first_socket);
                Downlink::Independent(
                    Box::pin(self.reserve_xhttp_download(leg, target, deadline, cancel, facts))
                        .await?,
                )
            } else {
                let socket = match first_socket {
                    Some(socket) => socket,
                    None => {
                        self.dial
                            .connect_resolved(target, deadline, cancel, facts)
                            .await?
                    }
                };
                Downlink::Shared(socket)
            };
            Ok::<_, VlessRawFailure>((up, down))
        };
        let (up, down) = match Box::pin(prepare(true, first_h1_socket)).await {
            Err(error)
                if error.kind == Kind::Platform(PlatformNetworkError::OutboundSocketLimit) =>
            {
                Box::pin(prepare(false, None)).await?
            }
            result => result?,
        };
        up.observe_parent(facts);
        let redial =
            self.h1_packet_redial(tasks, target.clone(), cancel.clone(), Arc::clone(facts));
        let io = match down {
            Downlink::Shared(down) => {
                upload
                    .open_shared(up, down, redial, deadline, cancel)
                    .await?
            }
            Downlink::Independent(down) => {
                let dedicated = matches!(&down, ReservedDownload::Http1 { .. });
                let mut io = Box::pin(upload.open(up, redial, async move |session| {
                    Box::pin(down.open(session, deadline, cancel)).await
                }))
                .await?;
                io.session.dedicated_h1 = dedicated;
                io
            }
        };
        Ok(RawIo::XhttpH1Packet(Box::new(io)))
    }

    async fn connect_negotiated_xhttp(
        &self,
        h2: &crate::xhttp_h2_outbound::UploadPlan,
        fallback: &H1,
        target: &crate::server_resolution::ResolvedServerTarget,
        dial: &crate::xhttp_h2_outbound::Dial<'_>,
        facts: &Arc<RawSessionFacts>,
        packet_redial: Option<crate::xhttp_h2_outbound::PacketRedial>,
    ) -> Result<RawIo, VlessRawFailure> {
        use crate::xhttp_h2_outbound::{ConnectFuture, Dial, NegotiatedTcp};

        let Dial {
            server: _,
            scope: _,
            deadline,
            cancel,
        } = *dial;
        let independent = self.plan.download.as_ref();
        let registry = self
            .plan
            .tcp
            .as_ref()
            .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
        let h1 = match fallback {
            H1::Stream(h1) => Some(h1.as_ref()),
            H1::Packet(_) => None,
        };
        let h1_slot = h1.map(crate::xhttp_h1_outbound::Client::admit);
        let split = independent.is_none() && !h2.is_duplex();
        let connect = move || -> ConnectFuture<'_> {
            Box::pin(self.dial.connect_resolved(target, deadline, cancel, facts))
        };
        match h2
            .pool
            .negotiate(registry, dial, split, h2.slot_kind(), connect)
            .await?
        {
            NegotiatedTcp::Http1(io) => {
                if let H1::Packet(h1_packet) = fallback {
                    return Box::pin(self.connect_h1_packet(
                        h1_packet,
                        target,
                        dial,
                        facts,
                        Some(*io),
                    ))
                    .await;
                }
                let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
                let h1 = h1.ok_or_else(missing)?;
                let slot = h1_slot.ok_or_else(missing)??;
                slot.observe_parent(facts);
                let stream = if let Some(leg) = independent {
                    let download =
                        Box::pin(self.reserve_xhttp_download(leg, target, deadline, cancel, facts))
                            .await?;
                    Box::pin(h1.open_with_download(
                        *io,
                        slot,
                        deadline,
                        cancel,
                        async move |session| {
                            Box::pin(download.open(session, deadline, cancel)).await
                        },
                    ))
                    .await?
                } else {
                    let download = if h1.split() {
                        Some(connect().await?)
                    } else {
                        None
                    };
                    h1.open(*io, download, slot, deadline, cancel).await?
                };
                Ok(RawIo::XhttpH1(Box::new(stream)))
            }
            NegotiatedTcp::Http2 {
                upload: slot,
                download,
            } => {
                drop(h1_slot);
                slot.observe_parents(facts, download.as_ref());
                let stream = if let Some(leg) = independent {
                    let download =
                        Box::pin(self.reserve_xhttp_download(leg, target, deadline, cancel, facts))
                            .await?;
                    let dedicated = matches!(&download, ReservedDownload::Http1 { .. });
                    let mut stream = Box::pin(h2.open(
                        slot,
                        packet_redial,
                        deadline,
                        cancel,
                        async move |session| {
                            Box::pin(download.open(session, deadline, cancel)).await
                        },
                    ))
                    .await?;
                    stream.session.dedicated_h1 = dedicated;
                    stream
                } else if let Some(download) = download {
                    h2.open_shared(slot, download, packet_redial, deadline, cancel)
                        .await?
                } else {
                    h2.open_duplex(slot, deadline, cancel).await?
                };
                Ok(RawIo::XhttpH2(Box::new(stream)))
            }
        }
    }

    async fn reserve_xhttp_download<'a>(
        &'a self,
        leg: &'a XhttpDownloadEndpoint,
        primary: &crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &'a CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<ReservedDownload<'a>, VlessRawFailure> {
        let target = leg.resolve(primary, deadline, cancel).await?;
        Box::pin(leg.reserve_at(
            &target,
            deadline,
            cancel,
            facts,
            self.plan.tcp.as_ref(),
            #[cfg(feature = "transport-xhttp-h3")]
            self.plan.quic.as_deref(),
        ))
        .await
    }

    async fn resolve_server(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(crate::server_resolution::ResolvedServerTarget, SocketAddr), VlessRawFailure> {
        let target = self.dial.resolve(deadline, cancel, expected_scope).await?;
        let pool_addr = target.pool_or_peer_socket_addr();
        Ok((target, pool_addr))
    }

    #[cfg(feature = "transport-xhttp-h3")]
    async fn connect_h3(
        &self,
        xhttp: &crate::xhttp_h3_outbound::ClientPlan,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        use super::xhttp_download::DownloadCarrier;
        let target = self.dial.resolve(deadline, cancel, expected_scope).await?;
        let registry = self
            .plan
            .quic
            .as_ref()
            .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
        let (mut dial, candidates) = self.dial.quic_attempt(&target, deadline, cancel);
        let download_dial = if let Some(leg) = self.plan.download.as_ref() {
            let dl_target = leg.resolve(&target, deadline, cancel).await?;
            dial.scope = dl_target.scope();
            if matches!(&leg.managed, DownloadCarrier::Http3(_)) {
                Some(
                    Box::pin(leg.reserve_at(
                        &dl_target,
                        deadline,
                        cancel,
                        facts,
                        self.plan.tcp.as_ref(),
                        Some(registry),
                    ))
                    .await?,
                )
            } else {
                Some(ReservedDownload::DeferredTcp {
                    tasks: self.plan.tcp.as_ref(),
                    leg,
                    target: dl_target,
                    facts: Arc::clone(facts),
                })
            }
        } else {
            None
        };
        let (io, lease) =
            Box::pin(xhttp.dial_candidates(registry, &dial, &candidates, download_dial)).await?;
        io.observe_parents(facts);
        facts.update(|state| {
            state.authenticated_at = Some(Instant::now());
            state.tcp_or_tls_ready_at = state.authenticated_at;
            state.negotiated_alpn_escaped = Some("h3".to_owned());
            state.negotiated_tls_version = Some(u16::from(rustls::ProtocolVersion::TLSv1_3));
        });
        Ok(RawIo::with_network_lease(
            RawIo::XhttpH3(Box::new(io)),
            lease,
        ))
    }

    fn h1_packet_redial(
        &self,
        tasks: &Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>,
        target: crate::server_resolution::ResolvedServerTarget,
        cancel: CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> crate::xhttp_h1_packet_outbound::Redial {
        let route = Arc::clone(self.dial);
        crate::xhttp_h1_packet_outbound::Redial::new(
            tasks,
            Arc::new(move |deadline| {
                let route = Arc::clone(&route);
                let target = target.clone();
                let cancel = cancel.clone();
                let facts = Arc::clone(&facts);
                Box::pin(async move {
                    route
                        .connect_resolved(&target, deadline, &cancel, &facts)
                        .await
                })
            }),
        )
    }

    fn h2_packet_redial(
        &self,
        upload: &Arc<crate::xhttp_h2_outbound::UploadPlan>,
        registry: &Arc<crate::xhttp_h2_outbound::DriverRegistry>,
        target: crate::server_resolution::ResolvedServerTarget,
        cancel: CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> crate::xhttp_h2_outbound::PacketRedial {
        let route = Arc::clone(self.dial);
        let plan = Arc::clone(upload);
        let drivers = Arc::downgrade(registry);
        crate::xhttp_h2_outbound::PacketRedial::new(
            registry,
            Arc::new(move |deadline| {
                let route = Arc::clone(&route);
                let upload = Arc::clone(&plan);
                let target = target.clone();
                let cancel = cancel.clone();
                let facts = Arc::clone(&facts);
                let drivers = drivers.clone();
                Box::pin(async move {
                    let registry = drivers
                        .upgrade()
                        .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Cancelled))?;
                    let server = target.pool_or_peer_socket_addr();
                    let scope = target.scope();
                    let dial = crate::xhttp_h2_outbound::Dial {
                        server,
                        scope,
                        deadline,
                        cancel: &cancel,
                    };
                    let connect =
                        Box::pin(route.connect_resolved(&target, deadline, &cancel, &facts));
                    upload.pool.rotate_packet(&registry, &dial, connect).await
                })
            }),
        )
    }
}
