// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transport and security selected for a native inbound, before any listener is bound.

#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
pub(in crate::inbound) mod datagram;
mod prepare;
mod security;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]
mod session;
#[cfg(feature = "transport-xhttp")]
mod xhttp;
#[cfg(feature = "transport-xhttp")]
mod xhttp_application;
#[cfg(feature = "transport-xhttp")]
mod xhttp_config;
#[cfg(feature = "transport-xhttp")]
mod xhttp_tcp;

#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use super::InboundServices;
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(any(
    feature = "transport-grpc",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use std::time::Duration;
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use weneed_reality_server_flight::CancellationToken;

pub use prepare::{InboundTransportError, PreparedTransport, TransportRequirements};
pub use security::{validate_reality_transport_alpn, validate_tls_transport_alpn};
#[cfg(feature = "transport-mkcp")]
pub(crate) use session::MkcpHandler;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]
pub(crate) use session::{SessionFuture, StreamHandler, StreamRequest};
#[cfg(feature = "transport-xhttp")]
pub use xhttp::XhttpInbound;
#[cfg(feature = "transport-xhttp")]
pub(crate) use xhttp_application::Applications;
#[cfg(feature = "transport-xhttp")]
pub(crate) use xhttp_tcp::serve_xhttp_tcp;

/// Shared UDP listener runtime parameters for `mKCP` and `QUIC` inbound carriers.
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
pub struct UdpCarrierListenerContext {
    pub local_addr: SocketAddr,
    pub services: Arc<InboundServices>,
    pub listener_budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    pub access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    pub admission_stop: Option<CancellationToken>,
    pub stop: CancellationToken,
}

/// Immutable carrier parameters shared by all native stream protocols.
#[derive(Clone)]
pub enum InboundTransport {
    Tcp(Option<Arc<weneed_config_adapter::TcpHttpHeaderPlan>>),
    #[cfg(feature = "transport-ws")]
    Ws(Arc<crate::ws_transport::WsOptions>),
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(Arc<weneed_config_adapter::HttpUpgradePlan>),
    #[cfg(feature = "transport-legacy-http")]
    Http1(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-legacy-http")]
    H2(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-grpc")]
    Grpc {
        options: crate::grpc_server::GrpcServerOptions,
        limits: crate::plain_vless_server::PlainVlessServerPolicy,
        drain_budget: Duration,
    },
    #[cfg(feature = "transport-xhttp")]
    Xhttp(Arc<XhttpInbound>),
    #[cfg(feature = "transport-mkcp")]
    Mkcp(Arc<MkcpInbound>),
    #[cfg(feature = "transport-quic")]
    Quic(Arc<QuicInbound>),
}

impl InboundTransport {
    #[must_use]
    pub fn is_tcp_transport(&self) -> bool {
        match self {
            Self::Tcp(_) => true,
            #[cfg(feature = "transport-ws")]
            Self::Ws(_) => true,
            #[cfg(feature = "transport-httpupgrade")]
            Self::HttpUpgrade(_) => true,
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(_) | Self::H2(_) => true,
            #[cfg(feature = "transport-grpc")]
            Self::Grpc { .. } => true,
            #[cfg(feature = "transport-xhttp")]
            Self::Xhttp(xhttp) => xhttp.owns_tcp(),
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp(_) => false,
            #[cfg(feature = "transport-quic")]
            Self::Quic(_) => false,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn is_xhttp(&self) -> bool {
        matches!(self, Self::Xhttp(_))
    }
}

#[cfg(feature = "transport-mkcp")]
pub struct MkcpInbound {
    pub options: crate::mkcp::Options,
    pub limits: crate::plain_vless_server::PlainVlessServerPolicy,
    pub drain_budget: Duration,
}

/// TLS and transport policy for a QUIC UDP listener.
#[cfg(feature = "transport-quic")]
pub struct QuicInbound {
    pub tls: weneed_tls_certs::raw_tls_config::PreparedServerTls,
    pub quic_plan: weneed_config_adapter::QuicPlan,
    pub limits: crate::plain_vless_server::PlainVlessServerPolicy,
    pub general_quic: weneed_config_adapter::NativeQuicGeneralPlan,
    pub drain_budget: Duration,
}
