// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exactly one stream transport is selected for an endpoint. A registry
//! belongs to its transport and cannot be acquired by an unrelated carrier.

#[cfg(feature = "transport-grpc")]
use super::physical::PhysicalDial;
#[cfg(feature = "transport-quic")]
use super::types::RawEndpointPrepareContext;
use super::types::VlessRawPrepareError;
use std::sync::Arc;
#[cfg(any(
    feature = "transport-quic",
    feature = "transport-ws",
    feature = "transport-httpupgrade"
))]
use weneed_config_adapter::StreamSecurityPlan;
use weneed_config_adapter::{OutboundHandlerPlan, StreamNetwork};

#[derive(Clone)]
pub(super) enum Transport {
    Tcp(Option<Arc<weneed_config_adapter::TcpHttpHeaderPlan>>),
    #[cfg(feature = "transport-ws")]
    WebSocket(Box<crate::ws_transport::WsOptions>),
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(Box<weneed_stream_transport::http_upgrade::Client>),
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-grpc")]
    Grpc(Box<crate::grpc_client::GrpcClientPool>),
    #[cfg(feature = "transport-mkcp")]
    Mkcp {
        options: Arc<crate::mkcp::Options>,
        driver: Option<crate::mkcp::client::ClientDriverHandle>,
    },
    #[cfg(feature = "transport-quic")]
    Quic {
        client: Arc<crate::vless_quic::client::Client>,
        registry: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
    },
    #[cfg(feature = "transport-xhttp")]
    Xhttp(Box<super::xhttp_plan::XhttpPlan>),
}

impl Transport {
    pub(super) fn prepare(
        outbound: &OutboundHandlerPlan,
        #[cfg(feature = "transport-grpc")] dial: &Arc<PhysicalDial>,
        #[cfg(feature = "transport-quic")] ctx: &RawEndpointPrepareContext<'_>,
        #[cfg(feature = "transport-grpc")] protocol: &'static str,
    ) -> Result<Self, VlessRawPrepareError> {
        let Some(stream) = outbound.stream() else {
            return Ok(Self::Tcp(None));
        };
        let unsupported = VlessRawPrepareError::Unsupported;
        match stream.network() {
            StreamNetwork::Tcp => Ok(Self::Tcp(stream.tcp_header().cloned().map(Arc::new))),
            #[cfg(feature = "transport-ws")]
            StreamNetwork::Ws => {
                let plan = stream.ws().ok_or(unsupported("missing WS plan"))?;
                let host = host_header(outbound, stream.security());
                Ok(Self::WebSocket(Box::new(crate::ws_core::options(
                    plan, &host,
                ))))
            }
            #[cfg(feature = "transport-httpupgrade")]
            StreamNetwork::HttpUpgrade => {
                let plan = stream
                    .http_upgrade()
                    .ok_or(unsupported("missing HTTP Upgrade plan"))?;
                let host = plan
                    .host()
                    .map_or_else(|| host_header(outbound, stream.security()), str::to_owned);
                Ok(Self::HttpUpgrade(Box::new(weneed_stream_transport::http_upgrade::Client {
                    plan: plan.clone(),
                    host,
                })))
            }
            #[cfg(feature = "transport-grpc")]
            StreamNetwork::Grpc => {
                let plan = stream.grpc().ok_or(unsupported("missing gRPC plan"))?;
                let pool = grpc_pool(outbound, dial, protocol, plan);
                Ok(Self::Grpc(Box::new(pool)))
            }
            #[cfg(feature = "transport-legacy-http")]
            StreamNetwork::Http1 | StreamNetwork::H2 => {
                let plan = stream
                    .legacy_http()
                    .ok_or(unsupported("missing legacy HTTP plan"))?;
                Ok(Self::LegacyHttp(Arc::new(plan.clone())))
            }
            #[cfg(feature = "transport-mkcp")]
            StreamNetwork::Mkcp => {
                let plan = stream.mkcp().ok_or(unsupported("missing mKCP plan"))?;
                Ok(Self::Mkcp {
                    options: Arc::new(crate::mkcp::Options::from_plan(plan)),
                    driver: None,
                })
            }
            #[cfg(feature = "transport-quic")]
            StreamNetwork::Quic => {
                let plan = stream.quic().ok_or(unsupported("missing QUIC plan"))?;
                let tls = match stream.security() {
                    StreamSecurityPlan::Tls(tls) => tls.raw_client(),
                    _ => None,
                }
                .ok_or(unsupported(
                    "QUIC transport requires TLS with a verified server name",
                ))?;
                let client = crate::vless_quic::client::Client::prepare_with_quic_limits(
                    plan,
                    tls,
                    ctx.quic_general,
                    ctx.quic_limits,
                )?;
                Ok(Self::Quic {
                    client: Arc::new(client),
                    registry: None,
                })
            }
            _ => Err(unsupported("non-raw transport")),
        }
    }

    pub(super) fn serialize_admission(&self) -> bool {
        match self {
            #[cfg(feature = "transport-grpc")]
            Self::Grpc(_) => false,
            #[cfg(feature = "transport-quic")]
            Self::Quic { .. } => false,
            #[cfg(feature = "transport-xhttp")]
            Self::Xhttp(plan) => plan.serialize_admission(),
            _ => true,
        }
    }

    pub(super) fn requires_http1(&self) -> bool {
        match self {
            #[cfg(feature = "transport-ws")]
            Self::WebSocket(_) => true,
            #[cfg(feature = "transport-httpupgrade")]
            Self::HttpUpgrade(_) => true,
            _ => false,
        }
    }
}

#[cfg(any(feature = "transport-ws", feature = "transport-httpupgrade"))]
fn host_header(outbound: &OutboundHandlerPlan, security: &StreamSecurityPlan) -> String {
    use std::net::IpAddr;
    use weneed_config_adapter::{AddressPlan, RealityPlan};
    let default_scheme_port = match security {
        StreamSecurityPlan::Tls(plan) => {
            if let Some(host) = plan.server_name() {
                return host.to_owned();
            }
            443
        }
        StreamSecurityPlan::Reality(RealityPlan::Client(plan)) => {
            return plan.server_name().to_owned();
        }
        StreamSecurityPlan::Reality(_) => 443,
        StreamSecurityPlan::None => 80,
    };
    outbound
        .protocol()
        .stream_server()
        .and_then(|physical| physical.endpoint.network())
        .map_or_else(
            || "localhost".to_owned(),
            |(address, port)| {
                let host = match address {
                    AddressPlan::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
                    AddressPlan::Ip(ip) => ip.to_string(),
                    AddressPlan::Domain(domain) => domain.clone(),
                };
                if port == default_scheme_port {
                    host
                } else {
                    format!("{host}:{port}")
                }
            },
        )
}

#[cfg(feature = "transport-grpc")]
fn grpc_pool(
    outbound: &OutboundHandlerPlan,
    dial: &Arc<PhysicalDial>,
    label: &'static str,
    plan: &weneed_config_adapter::GrpcPlan,
) -> crate::grpc_client::GrpcClientPool {
    use super::helpers::grpc_default_authority;
    use crate::vless_raw_state::{RawSessionFacts, VlessRawSecurity};
    use std::io;
    let is_unix = matches!(dial.server, super::types::PhysicalServer::Unix(_));
    let options = crate::grpc_client::GrpcClientOptions::from_plan(
        plan,
        &grpc_default_authority(outbound, ""),
        dial.security.kind() != VlessRawSecurity::Plain,
    );
    let physical = Arc::clone(dial);
    let connector: crate::grpc_client::GrpcConnector = Arc::new(move |deadline, cancel| {
        let physical = Arc::clone(&physical);
        Box::pin(async move {
            let facts = Arc::new(RawSessionFacts::new());
            let io = physical
                .connect_stream(deadline, &cancel, &facts)
                .await
                .map_err(|error| {
                    io::Error::other(crate::vless_raw_state::record_protocol_failure(
                        &facts, error, label,
                    ))
                })?;
            debug_assert!(
                is_unix || io.network_lease().is_some(),
                "raw parent connections carry an instance network lease"
            );
            let alpn = io.negotiated_alpn();
            if !crate::grpc_policy::grpc_carrier_alpn_is_compatible(physical.security.kind(), alpn)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC carrier selected an incompatible ALPN",
                ));
            }
            Ok((io, facts))
        })
    });
    let mut pool = crate::grpc_client::GrpcClientPool::new_with_authority(
        options,
        crate::GrpcCorePolicy::strict(),
        connector,
        dial.platform.network_authority().clone(),
    );
    pool.configure_native_pool(plan);
    pool
}
