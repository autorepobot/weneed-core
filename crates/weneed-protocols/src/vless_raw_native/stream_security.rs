// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single security choice for the TCP family. A direct connection returns
//! its actual winner so control protocols can bind data to the same peer.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use weneed_config_adapter::StreamSecurityPlan;
use weneed_routing_core::Host;

use super::helpers::{
    RawTransportDialContext, connect_detour_resolved_target_transport_with_ctx,
    connect_reality_candidates, connect_unix_transport_with_ctx,
};
use super::security_plan::SecurityPlan;
use super::tls_client::PreparedTlsClient;
use super::types::VlessRawPrepareError;
use weneed_stream_transport::reality_client::RealityClientConnector;
use crate::server_resolution::ResolvedServerTarget;
use crate::policy_types::UnixDialBuffers;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase, VlessRawSecurity,
};
use crate::{CoreVlessClientConfig, PlatformNetwork, PlatformNetworkPurpose};

#[derive(Clone)]
pub enum StreamSecurity {
    Plain,
    Tls(Arc<PreparedTlsClient>),
    Reality(Arc<RealityClientConnector>),
}

impl StreamSecurity {
    /// Prepare a non-multiplexed security layer for an ordinary byte stream.
    ///
    /// # Errors
    /// Rejects server-side settings and missing client security dependencies.
    pub fn prepare(
        plan: Option<&StreamSecurityPlan>,
        client: Option<&CoreVlessClientConfig>,
        platform: &PlatformNetwork,
        reality_alpn: &'static [&'static [u8]],
    ) -> Result<Self, VlessRawPrepareError> {
        SecurityPlan {
            client,
            platform,
            reality_alpn,
            vision: false,
            integrated_tls: false,
            roots: None,
            #[cfg(feature = "transport-xhttp")]
            ech_role: None,
        }
        .stream(plan)
    }

    #[must_use]
    pub const fn kind(&self) -> VlessRawSecurity {
        match self {
            Self::Plain => VlessRawSecurity::Plain,
            Self::Tls(_) => VlessRawSecurity::Tls,
            Self::Reality(_) => VlessRawSecurity::Reality,
        }
    }

    pub(super) fn connectors(
        &self,
    ) -> (Option<&RealityClientConnector>, Option<&PreparedTlsClient>) {
        match self {
            Self::Plain => (None, None),
            Self::Tls(tls) => (None, Some(tls.as_ref())),
            Self::Reality(connector) => (Some(connector.as_ref()), None),
        }
    }

    /// # Errors
    /// Propagates a Unix dial or security handshake failure.
    pub async fn connect_unix(
        &self,
        path: &str,
        buffers: UnixDialBuffers,
        ctx: RawTransportDialContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        let (reality, tls) = self.connectors();
        connect_unix_transport_with_ctx(path, buffers, ctx, reality, tls).await
    }

    /// # Errors
    /// Propagates resolution, detour admission or authentication failure.
    pub async fn connect_detour(
        &self,
        target: &ResolvedServerTarget,
        ctx: RawTransportDialContext<'_>,
    ) -> Result<(RawIo, usize, Host), VlessRawFailure> {
        let (reality, tls) = self.connectors();
        connect_detour_resolved_target_transport_with_ctx(target, ctx, reality, tls).await
    }

    /// # Errors
    /// Rejects empty input and propagates connection and authentication errors.
    pub async fn connect_candidates(
        &self,
        purpose: PlatformNetworkPurpose,
        candidates: &[(SocketAddr, Option<IpAddr>)],
        ctx: RawTransportDialContext<'_>,
    ) -> Result<(RawIo, SocketAddr), VlessRawFailure> {
        match self {
            Self::Reality(connector) => {
                connect_reality_candidates(connector, candidates, ctx).await
            }
            Self::Tls(tls) => {
                let (io, lease, reservation, peer) =
                    Box::pin(tls.connect_and_authenticate_candidates_with_ctx(
                        ctx.platform,
                        purpose,
                        candidates,
                        ctx.scope,
                        ctx.tls_handshake(),
                    ))
                    .await?;
                Ok((RawIo::with_tcp_socket(io, lease, reservation), peer))
            }
            Self::Plain => {
                let anti_dpi = ctx.platform.effective_tcp_anti_dpi(false, None, None);
                let (socket, lease, reservation) =
                    crate::plain_tcp::connect_plain_tcp_platform_candidates(
                        ctx.platform,
                        purpose,
                        candidates,
                        ctx.deadline,
                        ctx.scope,
                        ctx.cancel,
                        ctx.facts,
                        anti_dpi.is_some(),
                    )
                    .await?;
                let peer = selected_peer(&socket, candidates)?;
                ctx.facts
                    .update(|s| s.tcp_or_tls_ready_at = s.tcp_connected_at);
                Ok((
                    RawIo::with_tcp_socket(
                        RawIo::from_platform_tcp(socket, anti_dpi),
                        lease,
                        reservation,
                    ),
                    peer,
                ))
            }
        }
    }
}

pub(super) fn selected_peer(
    socket: &weneed_platform_net::PlatformTcpStream,
    candidates: &[(SocketAddr, Option<IpAddr>)],
) -> Result<SocketAddr, VlessRawFailure> {
    match candidates {
        [] => Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        )),
        [(peer, _)] => Ok(*peer),
        _ => socket
            .peer_addr()
            .map_err(|e| VlessRawFailure::io(Phase::Connect, &e)),
    }
}
