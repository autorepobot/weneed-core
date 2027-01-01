// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nowhere (`NW3`) Portal inbound runtime shared across TLS 1.3 and QUIC v1 carriers,
//! handling both `AuthRole::Vector` business flows and `AuthRole::Egress` standby registrations.

use std::io;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use weneed_config_adapter::{
    GeneralQuicLimits, InboundHandlerPlan, InboundProtocolPlan, NativeAccountControl,
    NativeNowhereInboundPlan, NativeQuicGeneralPlan,
};
use weneed_nowhere_wire::auth::{
    AUTH_FRAME_LEN, AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LEN, SharedKey,
};
use weneed_nowhere_wire::morph::{MorphKeys, MorphReplayRegistry};
use weneed_platform_net::connection_budget::{InboundSessionPermit, StreamBudget};
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_platform_net::prefixed_io::PrefixedIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AccountProtocol, InboundIdentity, InboundPrincipal, InboundProtocol, OwnedInboundUser,
};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use weneed_tls_certs::raw_tls_config::{PreparedServerTls, prepared_server_with_admission};
use weneed_tls_certs::tls_client_auth::{ClientCertificateAdmission, bind_mtls_cancellation};
use zeroize::Zeroizing;

use super::address::{map_morph_cipher, map_morph_grade};
use super::flow::{Flow, FlowOwner, FlowResult, handshake_error};
use super::morph_tcp::{MorphServerAcceptParams, accept_morph_server_tls};
use crate::CoreHostPolicy;
use crate::inbound::{DynHandshakeDropGuard, InboundServices, PendingStream};
use crate::raw_server_async_session::select_establishment;
use crate::socks_async_session::AsyncSocksSessionObserver;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination as End,
};
use crate::socks_session::SocksSessionError;
use crate::tls_bridge::{
    AcceptServerTlsOutcome, accept_server_tls_async, sni_or_local_ip_matches_cert,
};

/// Prepared `protocol = "nowhere"` Portal inbound shared across configured TCP (TLS)
/// and UDP (QUIC) listeners.
pub struct Portal {
    pub(super) tag: Box<str>,
    pub(super) plan: NativeNowhereInboundPlan,
    pub(super) identity: Arc<InboundIdentity>,
    pub(super) tls: PreparedServerTls,
    pub(super) reject_unknown_sni: bool,
    pub(super) auth_keys: AuthKeys,
    pub(super) morph_keys: MorphKeys,
    pub(super) replay: Arc<MorphReplayRegistry>,
    #[cfg(feature = "quic")]
    pub(super) general_quic: NativeQuicGeneralPlan,
    #[cfg(feature = "quic")]
    pub(super) quic_limits: GeneralQuicLimits,
    #[cfg(feature = "quic")]
    pub(super) listen_tracker: Arc<super::quic::ListenOriginTracker>,
    #[cfg(feature = "quic")]
    pub(super) initial_hellos: Option<Arc<crate::hysteria2::quic_ech::QuicInitialHelloCache>>,
}

impl Portal {
    /// Prepares a Nowhere Portal inbound from a validated [`InboundHandlerPlan`].
    ///
    /// # Errors
    /// Returns a static error message if the handler is not a `Nowhere` inbound,
    /// its `SharedKey` is malformed, or server TLS certificate preparation fails.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        _policy: CoreHostPolicy,
        #[cfg(feature = "quic")] general_quic: NativeQuicGeneralPlan,
        #[cfg(not(feature = "quic"))] _general_quic: NativeQuicGeneralPlan,
        #[cfg(feature = "quic")] quic_limits: GeneralQuicLimits,
        #[cfg(not(feature = "quic"))] _quic_limits: GeneralQuicLimits,
        _ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let InboundProtocolPlan::Nowhere(plan) = handler.protocol() else {
            return Err("missing Nowhere inbound plan");
        };
        let raw_tls = plan.tls();
        let tls = prepared_server_with_admission(raw_tls)
            .map_err(|_| "invalid Nowhere server TLS configuration")?;
        let shared_key = SharedKey::from_ascii_bytes(plan.key_bytes())
            .map_err(|_| "invalid Nowhere SharedKey")?;
        let auth_keys = AuthKeys::derive(&shared_key);
        let morph_keys = MorphKeys::derive(&shared_key);
        let tag: Box<str> = handler.tag().into();
        #[cfg(feature = "quic")]
        let initial_hellos = (plan.has_quic_carrier() && raw_tls.ech().is_some())
            .then(|| Arc::new(crate::hysteria2::quic_ech::QuicInitialHelloCache::default()));

        Ok(Self {
            identity: Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Nowhere)),
            tag,
            plan: plan.clone(),
            tls,
            reject_unknown_sni: raw_tls.reject_unknown_sni(),
            auth_keys,
            morph_keys,
            replay: Arc::new(MorphReplayRegistry::new()),
            #[cfg(feature = "quic")]
            general_quic,
            #[cfg(feature = "quic")]
            quic_limits,
            #[cfg(feature = "quic")]
            listen_tracker: Arc::new(super::quic::ListenOriginTracker::default()),
            #[cfg(feature = "quic")]
            initial_hellos,
        })
    }

    #[must_use]
    pub fn plan(&self) -> &NativeNowhereInboundPlan {
        &self.plan
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub(super) fn principal(&self) -> InboundPrincipal {
        InboundPrincipal::authenticated(OwnedInboundUser::Account {
            protocol: AccountProtocol::Nowhere,
            account_id: self.plan.account_id().into(),
            name: self.plan.name().into(),
        })
    }

    pub(crate) async fn serve(
        &self,
        request: PendingStream<'_>,
        services: &InboundServices,
        report: &mut AsyncRawSocksSessionReport,
    ) -> FlowResult {
        if !self.plan.has_tls_carrier() {
            return Err(handshake_error(io::ErrorKind::PermissionDenied));
        }
        let PendingStream {
            stream,
            prefix,
            guard,
        } = request;
        let handshake_deadline = stream
            .admitted_at
            .checked_add(self.plan.tcp_handshake_timeout())
            .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
        let handshake = TcpHandshake {
            portal: self,
            services,
            observer: stream.observer,
            streams: stream.streams,
            endpoint: stream.endpoint,
            cancel: stream.cancellation,
            admitted_at: stream.admitted_at,
            handshake_deadline,
            guard,
            outer_permit: stream.outer_permit,
        };
        if self.plan.morph().enabled {
            handshake.serve_morph(stream.socket, prefix, report).await
        } else {
            handshake
                .serve_plain_tls(stream.socket, prefix, report)
                .await
        }
    }
}

struct TcpHandshake<'a> {
    portal: &'a Portal,
    services: &'a InboundServices,
    observer: &'a dyn AsyncSocksSessionObserver,
    streams: &'a StreamBudget,
    endpoint: InboundEndpointContext,
    cancel: &'a CancellationToken,
    admitted_at: Instant,
    handshake_deadline: Instant,
    guard: DynHandshakeDropGuard<'a>,
    outer_permit: Option<InboundSessionPermit>,
}

impl TcpHandshake<'_> {
    async fn finish_egress_tls_registration<IO>(
        self,
        stream: IO,
        admission: ClientCertificateAdmission,
        report: &mut AsyncRawSocksSessionReport,
    ) -> FlowResult
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(pool) = self
            .services
            .nowhere_egress_registry
            .pool_for_inbound_tag(&self.portal.tag)
        else {
            return Err(handshake_error(io::ErrorKind::PermissionDenied));
        };
        let Ok(admitted_policy) = self.services.tcp_dispatcher.admit_socks_policy(
            Some(&self.portal.tag),
            Some((
                self.portal.plan.account_id(),
                &NativeAccountControl::default(),
            )),
            self.endpoint.verified_client_ip(),
        ) else {
            return Err(handshake_error(io::ErrorKind::PermissionDenied));
        };
        let detached = pool
            .register_tls_standby(
                stream,
                admission,
                admitted_policy,
                self.outer_permit,
                &self.services.io_counters,
                self.handshake_deadline,
                self.cancel,
            )
            .await
            .map_err(|e| handshake_error(e.kind()))?;
        if detached {
            report.mark_detached_carrier();
        }
        Ok(End::DirectionsClosed)
    }

    async fn serve_morph(
        self,
        socket: InboundStreamIo,
        prefix: Vec<u8>,
        report: &mut AsyncRawSocksSessionReport,
    ) -> FlowResult {
        let listener = self.endpoint.socket_local();
        let morph = self.portal.plan.morph();
        let allow_egress = self.portal.plan.allows_egress_registration();
        let params = MorphServerAcceptParams {
            tls: &self.portal.tls,
            reject_unknown_sni: self.portal.reject_unknown_sni,
            grade: map_morph_grade(morph.grade),
            cipher: map_morph_cipher(morph.cipher),
            morph_keys: &self.portal.morph_keys,
            auth_keys: &self.portal.auth_keys,
            replay: &self.portal.replay,
            allow_egress,
            peer_ip: self.endpoint.verified_client_ip(),
            local_ip: Some(listener.ip()),
            handshake_deadline: self.handshake_deadline,
            cancel: self.cancel,
        };
        let (stream, admission, role) = match accept_morph_server_tls(socket, prefix, &params).await
        {
            Ok(established) => established,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => return Ok(End::Cancelled),
            Err(err) => return Err(handshake_error(err.kind())),
        };
        if role == AuthRole::Egress {
            return self
                .finish_egress_tls_registration(stream, admission, report)
                .await;
        }

        let _outer_permit = self.outer_permit;
        let (cancel, _mtls_guard) = bind_mtls_cancellation(self.cancel, &admission);
        let flow_deadline = Instant::now()
            .checked_add(self.services.establishment_timeout)
            .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
        let (reader, writer) = tokio::io::split(stream);
        let flow = Flow {
            owner: FlowOwner::Portal(self.portal),
            services: self.services,
            endpoint: self.endpoint,
            streams: self.streams,
            observer: self.observer,
            cancel: &cancel,
            admitted_at: self.admitted_at,
            deadline: flow_deadline,
        };
        flow.run(
            reader,
            writer,
            None,
            Some(self.guard),
            #[cfg(all(feature = "quic", feature = "udp-relay"))]
            None,
            report,
        )
        .await
        .outcome
    }

    async fn serve_plain_tls(
        self,
        socket: InboundStreamIo,
        prefix: Vec<u8>,
        report: &mut AsyncRawSocksSessionReport,
    ) -> FlowResult {
        let listener = self.endpoint.socket_local();
        let tls = &self.portal.tls;
        let tls_endpoint = tls.endpoint();
        let outcome = Box::pin(select_establishment(
            accept_server_tls_async(
                PrefixedIo {
                    io: socket,
                    prefix: Bytes::from(prefix),
                },
                &tls_endpoint,
                self.endpoint.verified_client_ip(),
                Some(listener.ip()),
                Some(listener),
            ),
            Some(self.handshake_deadline),
            self.cancel,
        ))
        .await
        .map_err(|e| handshake_error(e.kind()))?;
        let AcceptServerTlsOutcome::Established(mut stream) = outcome else {
            return Ok(End::DirectionsClosed);
        };
        if stream.negotiated_server_alpn() != Some(&b"nw3"[..])
            || stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || (self.portal.reject_unknown_sni
                && !sni_or_local_ip_matches_cert(
                    tls,
                    stream.requested_server_name(),
                    Some(listener.ip()),
                ))
        {
            return Err(handshake_error(io::ErrorKind::PermissionDenied));
        }
        let admission = tls
            .client_admission(stream.peer_certificates())
            .map_err(|_| handshake_error(io::ErrorKind::PermissionDenied))?;
        if !admission.allows_request() {
            return Err(handshake_error(io::ErrorKind::PermissionDenied));
        }
        let (cancel, mtls_guard) = bind_mtls_cancellation(self.cancel, &admission);
        let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
        stream
            .export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
            .map_err(|e| handshake_error(e.kind()))?;
        let mut tag = [0u8; AUTH_FRAME_LEN];
        select_establishment(
            stream.read_exact(&mut tag),
            Some(self.handshake_deadline),
            &cancel,
        )
        .await
        .map_err(|e| handshake_error(e.kind()))?;
        let allow_egress = self.portal.plan.allows_egress_registration();
        let role = self
            .portal
            .auth_keys
            .authenticate_frame(&tag, AuthTransport::Tls, &exporter, allow_egress)
            .map_err(|_| handshake_error(io::ErrorKind::PermissionDenied))?;
        if role == AuthRole::Egress {
            drop(mtls_guard);
            return self
                .finish_egress_tls_registration(stream, admission, report)
                .await;
        }

        let _outer_permit = self.outer_permit;
        let flow_deadline = Instant::now()
            .checked_add(self.services.establishment_timeout)
            .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
        let (reader, writer) = tokio::io::split(stream);
        let flow = Flow {
            owner: FlowOwner::Portal(self.portal),
            services: self.services,
            endpoint: self.endpoint,
            streams: self.streams,
            observer: self.observer,
            cancel: &cancel,
            admitted_at: self.admitted_at,
            deadline: flow_deadline,
        };
        flow.run(
            reader,
            writer,
            None,
            Some(self.guard),
            #[cfg(all(feature = "quic", feature = "udp-relay"))]
            None,
            report,
        )
        .await
        .outcome
    }
}
