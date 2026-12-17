// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Map a compiled stream plan to the carrier that will own its sockets.

use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::{
    GeneralQuicLimits, InboundHandlerPlan, NativeQuicGeneralPlan, StreamNetwork, StreamPlan,
};

use super::InboundTransport;
use super::security::prepare_security;
use crate::CoreHostPolicy;
use crate::inbound::InboundSecurity;
use crate::plain_vless_server::PlainVlessServerPolicy;

/// A shared carrier configuration failure before any socket is bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundTransportError {
    Unsupported(&'static str),
    Tls(weneed_tls_certs::raw_tls_config::RawTlsConfigError),
}

impl From<&'static str> for InboundTransportError {
    fn from(reason: &'static str) -> Self {
        Self::Unsupported(reason)
    }
}

impl InboundTransportError {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Unsupported(reason) => reason,
            Self::Tls(_) => "inbound TLS server configuration failed",
        }
    }
}

/// Only protocol-specific requirements cross the preparation boundary.
#[derive(Clone, Copy, Default)]
pub struct TransportRequirements {
    pub vision: bool,
    pub alpn_fallback: bool,
    pub handshake_timeout: Option<Duration>,
}

pub struct PreparedTransport {
    pub security: InboundSecurity,
    pub transport: InboundTransport,
    pub limits: PlainVlessServerPolicy,
    pub establishment_timeout: Duration,
}

type Prepared = Result<(InboundSecurity, InboundTransport), InboundTransportError>;

impl PreparedTransport {
    /// # Errors
    /// Rejects unsupported feature combinations and invalid limits or cryptographic settings.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        policy: CoreHostPolicy,
        quic: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
        requirements: TransportRequirements,
    ) -> Result<Self, InboundTransportError> {
        let host_timeout = policy.listener().session().establishment_timeout();
        let timeout = requirements.handshake_timeout.unwrap_or(host_timeout);
        let limits = PlainVlessServerPolicy::new(
            policy.listener().max_active_sessions(),
            policy.listener().max_pending_handshakes(),
            policy.connect_poll_interval(),
        )
        .and_then(|p| p.with_handshake_timeout(timeout))
        .map_err(|_| "invalid inbound server limits")?;
        let establishment_timeout = host_timeout.max(timeout);
        let (security, transport) = if let Some(stream) = handler.stream() {
            let params = Parameters {
                stream,
                requirements,
                #[cfg(any(
                    feature = "transport-grpc",
                    feature = "transport-mkcp",
                    feature = "transport-quic",
                    feature = "transport-xhttp"
                ))]
                policy,
                #[cfg(any(
                    feature = "transport-grpc",
                    feature = "transport-mkcp",
                    feature = "transport-quic",
                    feature = "transport-xhttp"
                ))]
                limits,
                #[cfg(any(
                    feature = "transport-mkcp",
                    feature = "transport-quic",
                    feature = "transport-xhttp"
                ))]
                unix: !handler.unix_listeners().is_empty(),
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                quic,
                #[cfg(feature = "transport-xhttp-h3")]
                quic_limits,
                #[cfg(feature = "transport-xhttp")]
                establishment_timeout,
            };
            params.select()?
        } else {
            (InboundSecurity::None, InboundTransport::Tcp(None))
        };
        // These inputs are part of the common build interface even without QUIC.
        #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
        let _ = quic;
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = quic_limits;
        Ok(Self {
            security,
            transport,
            limits,
            establishment_timeout,
        })
    }
}

pub(super) struct Parameters<'a> {
    pub stream: &'a StreamPlan,
    pub requirements: TransportRequirements,
    #[cfg(any(
        feature = "transport-grpc",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub policy: CoreHostPolicy,
    #[cfg(any(
        feature = "transport-grpc",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub limits: PlainVlessServerPolicy,
    #[cfg(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub unix: bool,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub quic: NativeQuicGeneralPlan,
    #[cfg(feature = "transport-xhttp-h3")]
    pub quic_limits: GeneralQuicLimits,
    #[cfg(feature = "transport-xhttp")]
    pub establishment_timeout: Duration,
}

impl Parameters<'_> {
    fn select(&self) -> Prepared {
        use InboundTransport as Transport;
        let stream = self.stream;
        let standard = |transport| {
            let security = prepare_security(stream, self.requirements, false)?;
            Ok((security, transport))
        };
        match stream.network() {
            StreamNetwork::Tcp => {
                standard(Transport::Tcp(stream.tcp_header().cloned().map(Arc::new)))
            }
            #[cfg(feature = "transport-ws")]
            StreamNetwork::Ws => {
                let plan = stream.ws().ok_or("missing inbound WebSocket settings")?;
                standard(Transport::Ws(Arc::new(crate::ws_core::options(plan, ""))))
            }
            #[cfg(not(feature = "transport-ws"))]
            StreamNetwork::Ws => Err("WebSocket inbound requires transport-ws".into()),
            #[cfg(feature = "transport-httpupgrade")]
            StreamNetwork::HttpUpgrade => {
                let plan = stream
                    .http_upgrade()
                    .ok_or("missing inbound HTTP Upgrade settings")?;
                standard(Transport::HttpUpgrade(Arc::new(plan.clone())))
            }
            #[cfg(not(feature = "transport-httpupgrade"))]
            StreamNetwork::HttpUpgrade => {
                Err("HTTP Upgrade inbound requires transport-httpupgrade".into())
            }
            #[cfg(feature = "transport-legacy-http")]
            StreamNetwork::Http1 | StreamNetwork::H2 => {
                use weneed_config_adapter::LegacyHttpVersions;
                let plan = stream
                    .legacy_http()
                    .ok_or("missing inbound legacy HTTP settings")?;
                let security = prepare_security(
                    stream,
                    self.requirements,
                    plan.versions() == LegacyHttpVersions::H2Only,
                )?;
                let transport = if plan.versions() == LegacyHttpVersions::H1Only {
                    Transport::Http1(Arc::new(plan.clone()))
                } else {
                    Transport::H2(Arc::new(plan.clone()))
                };
                Ok((security, transport))
            }
            #[cfg(not(feature = "transport-legacy-http"))]
            StreamNetwork::Http1 | StreamNetwork::H2 => {
                Err("HTTP inbound requires transport-legacy-http".into())
            }
            #[cfg(feature = "transport-grpc")]
            StreamNetwork::Grpc => self.grpc(),
            #[cfg(not(feature = "transport-grpc"))]
            StreamNetwork::Grpc => Err("gRPC inbound requires transport-grpc".into()),
            #[cfg(feature = "transport-mkcp")]
            StreamNetwork::Mkcp => self.mkcp(),
            #[cfg(not(feature = "transport-mkcp"))]
            StreamNetwork::Mkcp => Err("mKCP inbound requires transport-mkcp".into()),
            #[cfg(feature = "transport-quic")]
            StreamNetwork::Quic => self.quic(),
            #[cfg(not(feature = "transport-quic"))]
            StreamNetwork::Quic => Err("QUIC inbound requires transport-quic".into()),
            #[cfg(feature = "transport-xhttp")]
            StreamNetwork::Xhttp => super::xhttp_config::prepare(self),
            #[cfg(not(feature = "transport-xhttp"))]
            StreamNetwork::Xhttp => Err("XHTTP inbound requires transport-xhttp".into()),
        }
    }

    #[cfg(feature = "transport-grpc")]
    fn grpc(&self) -> Prepared {
        let plan = self.stream.grpc().ok_or("missing inbound gRPC settings")?;
        if !self.policy.grpc().valid() {
            return Err("invalid gRPC inbound policy bounds".into());
        }
        let security = prepare_security(self.stream, self.requirements, true)?;
        let drain_budget = self.policy.listener().shutdown_timeout();
        let options =
            crate::grpc_server::GrpcServerOptions::from_plan(plan, self.limits, drain_budget);
        Ok((
            security,
            InboundTransport::Grpc {
                options,
                limits: self.limits,
                drain_budget,
            },
        ))
    }

    #[cfg(feature = "transport-mkcp")]
    fn mkcp(&self) -> Prepared {
        if self.unix {
            return Err("Unix listener does not support mKCP".into());
        }
        let security = prepare_security(self.stream, self.requirements, false)?;
        if matches!(security, InboundSecurity::Reality(_)) {
            return Err("mKCP inbound does not support REALITY".into());
        }
        let plan = self.stream.mkcp().ok_or("missing inbound mKCP settings")?;
        Ok((
            security,
            InboundTransport::Mkcp(Arc::new(super::MkcpInbound {
                options: crate::mkcp::Options::from_plan(plan),
                limits: self.limits,
                drain_budget: self.policy.listener().shutdown_timeout(),
            })),
        ))
    }

    #[cfg(feature = "transport-quic")]
    fn quic(&self) -> Prepared {
        if self.unix {
            return Err("Unix listener does not support QUIC".into());
        }
        let plan = self.stream.quic().ok_or("missing inbound QUIC settings")?;
        let weneed_config_adapter::StreamSecurityPlan::Tls(tls_plan) = self.stream.security()
        else {
            return Err("QUIC inbound requires TLS".into());
        };
        let tls = super::security::server_tls(tls_plan)?;
        Ok((
            InboundSecurity::None,
            InboundTransport::Quic(Arc::new(super::QuicInbound {
                tls,
                quic_plan: plan.clone(),
                limits: self.limits,
                general_quic: self.quic,
                drain_budget: self.policy.listener().shutdown_timeout(),
            })),
        ))
    }
}
