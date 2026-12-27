// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A download owns its own resolution, security and reservation. H3 may
//! delay a TCP download without keeping the application endpoint alive.

use super::physical::PhysicalDial;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::xhttp_tcp_tasks::XhttpTcpTasks;
use std::io;
use std::sync::Arc;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_xhttp::xhttp_client_request::XhttpDownloadStream;

#[derive(Clone)]
pub struct XhttpDownloadEndpoint {
    pub(super) inherit_target: bool,
    pub(super) dial: PhysicalDial,
    pub(super) managed: DownloadCarrier,
    pub(super) non_tls_ech_gate: Option<weneed_tls_certs::ech_client::SharedMainEchIdentity>,
}

#[derive(Clone)]
pub(super) enum DownloadCarrier {
    Http1(Arc<crate::xhttp_h1_outbound::DownloadPlan>),
    Http2(Arc<crate::xhttp_h2_outbound::DownloadPlan>),
    Negotiated {
        h1: Arc<crate::xhttp_h1_outbound::DownloadPlan>,
        h2: Arc<crate::xhttp_h2_outbound::DownloadPlan>,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    Http3(Arc<crate::xhttp_h3_outbound::DownloadPlan>),
}

pub enum ReservedDownload<'a> {
    Http1 {
        plan: &'a crate::xhttp_h1_outbound::DownloadPlan,
        io: RawIo,
        slot: crate::xhttp_h1_outbound::H1StreamLease,
    },
    Http2 {
        plan: &'a crate::xhttp_h2_outbound::DownloadPlan,
        slot: crate::xhttp_h2_outbound::Reservation,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    Http3 {
        plan: &'a crate::xhttp_h3_outbound::DownloadPlan,
        registry: &'a crate::vless_quic::client::ClientRegistry,
        dial: crate::vless_quic::client::Dial<'a>,
        candidates: Vec<crate::vless_quic::client::DialCandidate>,
        facts: Arc<RawSessionFacts>,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    DeferredTcp {
        tasks: Option<&'a Arc<XhttpTcpTasks>>,
        leg: &'a XhttpDownloadEndpoint,
        target: crate::server_resolution::ResolvedServerTarget,
        facts: Arc<RawSessionFacts>,
    },
}

impl ReservedDownload<'_> {
    /// Opens the reserved XHTTP download carrier stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if reserving or opening the download transport fails.
    pub async fn open(
        self,
        session: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<XhttpDownloadStream, VlessRawFailure> {
        self.open_with_kind(session, deadline, cancel)
            .await
            .map(|(stream, _)| stream)
    }

    // Report the actual selected leg, including a deferred ALPN negotiation.
    pub(crate) async fn open_with_kind(
        self,
        session: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(XhttpDownloadStream, bool), VlessRawFailure> {
        let dedicated = matches!(&self, Self::Http1 { .. });
        let stream = match self {
            Self::Http1 { plan, io, slot } => plan
                .open(io, slot, session, deadline, cancel)
                .await
                .map(|reader| Box::new(reader) as XhttpDownloadStream),
            Self::Http2 { plan, slot } => plan
                .open(slot, session, deadline, cancel)
                .await
                .map(|reader| Box::new(reader) as XhttpDownloadStream),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Http3 {
                plan,
                registry,
                dial,
                candidates,
                facts,
            } => {
                let reader = plan.dial_candidates(registry, &dial, &candidates, session).await?;
                reader.observe_parent(&facts);
                Ok(Box::new(reader) as XhttpDownloadStream)
            }
            #[cfg(feature = "transport-xhttp-h3")]
            Self::DeferredTcp {
                tasks,
                leg,
                target,
                facts,
            } => {
                let reserved =
                    Box::pin(leg.reserve_at(&target, deadline, cancel, &facts, tasks, None))
                        .await?;
                return Box::pin(reserved.open_with_kind(session, deadline, cancel)).await;
            }
        }?;
        Ok((stream, dedicated))
    }
}

impl XhttpDownloadEndpoint {
    pub(super) async fn resolve(
        &self,
        main: &crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<crate::server_resolution::ResolvedServerTarget, VlessRawFailure> {
        if self.inherit_target {
            return Ok(main.clone());
        }
        self.dial.resolve(deadline, cancel, main.scope()).await
    }

    pub(super) async fn reserve_at<'a>(
        &'a self,
        target: &crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &'a CancellationToken,
        facts: &Arc<RawSessionFacts>,
        tcp: Option<&Arc<XhttpTcpTasks>>,
        #[cfg(feature = "transport-xhttp-h3")] quic: Option<
            &'a crate::vless_quic::client::ClientRegistry,
        >,
    ) -> Result<ReservedDownload<'a>, VlessRawFailure> {
        let missing = || VlessRawFailure::new(Phase::Connect, Kind::Internal);
        if let Some(gate) = &self.non_tls_ech_gate {
            let valid = tokio::select! {
                biased;
                ()=cancel.cancelled()=>return Err(VlessRawFailure::new(Phase::Authentication,Kind::Cancelled)),
                result=gate.wait_check_download_async(None,deadline)=>result,
            };
            if !valid {
                return Err(VlessRawFailure::tls(
                    Phase::Authentication,
                    &io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "XHTTP download missing ECH mismatches authenticated main leg",
                    ),
                ));
            }
        }
        let remote = target.pool_or_peer_socket_addr();
        let scope = target.scope();
        let reserved = match &self.managed {
            DownloadCarrier::Http1(plan) => {
                let slot = plan.admit()?;
                let io = self
                    .dial
                    .connect_resolved(target, deadline, cancel, facts)
                    .await?;
                Ok(ReservedDownload::Http1 { plan, io, slot })
            }
            DownloadCarrier::Http2(plan) => {
                let registry = tcp.ok_or_else(missing)?;
                let dial = crate::xhttp_h2_outbound::Dial {
                    server: remote,
                    scope,
                    deadline,
                    cancel,
                };
                let connect = self.dial.connect_resolved(target, deadline, cancel, facts);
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
                let registry = tcp.ok_or_else(missing)?;
                let dial = Dial {
                    server: remote,
                    scope,
                    deadline,
                    cancel,
                };
                let connect = move || -> ConnectFuture<'_> {
                    Box::pin(self.dial.connect_resolved(target, deadline, cancel, facts))
                };
                match Box::pin(h2.pool.negotiate(
                    registry,
                    &dial,
                    false,
                    crate::xhttp_h2_outbound::SlotKind::Fixed,
                    connect,
                ))
                .await?
                {
                    NegotiatedTcp::Http1(io) => Ok(ReservedDownload::Http1 {
                        plan: h1,
                        io: *io,
                        slot: h1_slot?,
                    }),
                    NegotiatedTcp::Http2 {
                        upload: slot,
                        download: None,
                    } => Ok(ReservedDownload::Http2 { plan: h2, slot }),
                    NegotiatedTcp::Http2 {
                        download: Some(_), ..
                    } => Err(missing()),
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            DownloadCarrier::Http3(plan) => {
                let registry = quic.ok_or_else(missing)?;
                let (dial, candidates) = self.dial.quic_attempt(target, deadline, cancel);
                Ok(ReservedDownload::Http3 {
                    plan,
                    registry,
                    dial,
                    candidates,
                    facts: Arc::clone(facts),
                })
            }
        }?;
        match &reserved {
            ReservedDownload::Http1 { slot, .. } => slot.observe_parent(facts),
            ReservedDownload::Http2 { slot, .. } => slot.observe_parents(facts, None),
            #[cfg(feature = "transport-xhttp-h3")]
            ReservedDownload::Http3 { .. } | ReservedDownload::DeferredTcp { .. } => {}
        }
        Ok(reserved)
    }
}
