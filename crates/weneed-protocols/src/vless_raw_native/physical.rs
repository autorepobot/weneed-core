// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One resolved path and one security policy per physical connection.
//! Redial closures borrow this plan without retaining a protocol's users,
//! multiplexers, application state or an unrelated download connection.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use super::helpers::RawTransportDialContext;
use super::stream_security::StreamSecurity;
#[cfg(feature = "transport-mkcp")]
use super::tls_client::PreparedTlsClient;
use super::types::PhysicalServer;
use crate::server_resolution::ResolvedServerTarget;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, VlessRawSecurity,
};
use crate::{PlatformNetwork, PlatformNetworkPurpose, ResolverScope};
use weneed_config_adapter::DirectDialSources;
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone)]
pub(super) enum Security {
    Stream(StreamSecurity),
    /// TLS negotiated by an integrated secure datagram transport.
    IntegratedTls,
}

impl Security {
    pub(super) const fn kind(&self) -> VlessRawSecurity {
        match self {
            Self::Stream(layer) => layer.kind(),
            Self::IntegratedTls => VlessRawSecurity::Tls,
        }
    }

    #[cfg(feature = "transport-mkcp")]
    pub(super) fn stream_tls(&self) -> Result<Option<&PreparedTlsClient>, VlessRawFailure> {
        match self {
            Self::Stream(StreamSecurity::Plain) => Ok(None),
            Self::Stream(StreamSecurity::Tls(tls)) => Ok(Some(tls)),
            Self::Stream(StreamSecurity::Reality(_)) | Self::IntegratedTls => Err(invalid_layer()),
        }
    }
}

fn invalid_layer() -> VlessRawFailure {
    VlessRawFailure::new(Phase::Authentication, Kind::Internal)
}

/// A prepared server connection, independent of the protocol running on it.
#[derive(Clone)]
pub struct PhysicalDial {
    pub(super) server: PhysicalServer,
    pub(super) platform: PlatformNetwork,
    pub(super) unix_buffers: crate::policy_types::UnixDialBuffers,
    pub(super) legacy_source: Option<IpAddr>,
    pub(super) sources: DirectDialSources,
    pub(super) security: Security,
    pub(super) purpose: PlatformNetworkPurpose,
    pub(super) counters: Arc<RawCounters>,
}

impl PhysicalDial {
    pub(super) fn source(&self, remote: SocketAddr) -> Option<IpAddr> {
        self.legacy_source
            .or_else(|| self.sources.for_address(remote.ip()))
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) fn quic_attempt<'a>(
        &'a self,
        target: &ResolvedServerTarget,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> (
        crate::vless_quic::client::Dial<'a>,
        Vec<crate::vless_quic::client::DialCandidate>,
    ) {
        use crate::vless_quic::client::{Dial, DialCandidate};
        let (source, candidates) = match target {
            ResolvedServerTarget::Socket {
                addr, candidates, ..
            } => (
                self.source(*addr),
                candidates
                    .iter()
                    .map(|&remote| DialCandidate {
                        remote,
                        source: self.source(remote),
                    })
                    .collect(),
            ),
            ResolvedServerTarget::DetourDomain { .. } => (None, Vec::new()),
        };
        (
            Dial {
                platform: &self.platform,
                remote: target.pool_or_peer_socket_addr(),
                detour_domain: target.detour_domain(),
                source,
                deadline,
                cancel,
                scope: target.scope(),
            },
            candidates,
        )
    }

    pub(super) async fn resolve(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<ResolverScope>,
    ) -> Result<ResolvedServerTarget, VlessRawFailure> {
        if cancel.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
        }
        if matches!(&self.server, PhysicalServer::Unix(_)) {
            // The Unix path owns the destination. Only the scope is consumed
            // from this placeholder when the stream is opened.
            return Ok(ResolvedServerTarget::single_socket(
                SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
                scope,
            ));
        }
        crate::plain_tcp::resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            scope,
        )
        .await
    }

    #[cfg(feature = "transport-grpc")]
    pub(super) async fn connect_stream(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<RawIo, VlessRawFailure> {
        let resolved = self.resolve(deadline, cancel, None).await?;
        self.connect_resolved(&resolved, deadline, cancel, facts)
            .await
    }

    /// Establish a stream and capture its authenticated TLS generation.
    ///
    /// # Errors
    /// Preserves name resolution, transport, scope and cancellation failures.
    pub async fn connect_parent(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        scope: Option<ResolverScope>,
    ) -> Result<(RawIo, Option<ResolverScope>, super::TlsSessionMeta), VlessRawFailure> {
        let target = self.resolve(deadline, cancel, scope).await?;
        let io = self
            .connect_resolved(&target, deadline, cancel, facts)
            .await?;
        let meta = match &self.security {
            Security::Stream(StreamSecurity::Tls(tls)) => tls.capture_raw_io_meta(&io),
            Security::Stream(_) => super::TlsSessionMeta::default(),
            Security::IntegratedTls => return Err(invalid_layer()),
        };
        Ok((io, target.scope(), meta))
    }

    pub(super) async fn connect_resolved(
        &self,
        target: &ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<RawIo, VlessRawFailure> {
        let context = RawTransportDialContext {
            platform: &self.platform,
            scope: target.scope(),
            deadline,
            cancel,
            facts,
            counters: &self.counters,
        };
        let Security::Stream(security) = &self.security else {
            return Err(invalid_layer());
        };
        if let PhysicalServer::Unix(path) = &self.server {
            return security
                .connect_unix(path, self.unix_buffers, context)
                .await;
        }
        match target {
            ResolvedServerTarget::Socket { candidates, .. } => {
                // Re-evaluate the local source for every target. A v6 fallback
                // must not inherit the first candidate's v4 source selection.
                let pairs: Vec<_> = candidates
                    .iter()
                    .map(|&addr| (addr, self.source(addr)))
                    .collect();
                security
                    .connect_candidates(self.purpose, &pairs, context)
                    .await
                    .map(|(io, _)| io)
            }
            ResolvedServerTarget::DetourDomain { .. } => security
                .connect_detour(target, context)
                .await
                .map(|(io, _, _)| io),
        }
    }
}
