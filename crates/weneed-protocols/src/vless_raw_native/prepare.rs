// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepare one protocol and exactly one carrier. Do not give a pool a clone
//! of an endpoint until its driver owners and network authority are installed.

use super::physical::{PhysicalDial, Security};
use super::protocol_plan::NativeEndpointProto;
use super::security_plan::SecurityPlan;
use super::transport::Transport;
use super::types::{
    PhysicalEndpointServerInput, PhysicalServer, RawEndpoint, RawEndpointPrepareContext,
    VlessRawPrepareError, WsDomainResolutionMode, prepare_physical_endpoint_server,
};
use crate::PlatformNetworkPurpose;
use crate::vless_raw_body::RawBodyKind;
use std::sync::Arc;
use weneed_config_adapter::{
    OutboundHandlerPlan, SendThroughAddressPlan, StreamNetwork, StreamPlan, StreamServer,
};

#[cfg_attr(
    unix,
    allow(
        clippy::unnecessary_wraps,
        reason = "Cross-platform helper returns Err(Unsupported) on non-Unix targets"
    )
)]
pub(super) fn prepare_unix_physical_server(
    path: &str,
    unsupported_msg: &'static str,
) -> Result<PhysicalServer, VlessRawPrepareError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(VlessRawPrepareError::Unsupported(unsupported_msg))
    }
    #[cfg(unix)]
    {
        let _ = unsupported_msg;
        Ok(PhysicalServer::Unix(Box::from(path)))
    }
}

fn physical_server(
    outbound: &OutboundHandlerPlan,
    physical: StreamServer<'_>,
    ctx: &RawEndpointPrepareContext<'_>,
) -> Result<PhysicalServer, VlessRawPrepareError> {
    let startup_ws = cfg!(feature = "transport-ws")
        && ctx.ws_domain_mode == WsDomainResolutionMode::Startup
        && outbound
            .stream()
            .is_some_and(|stream| stream.network() == StreamNetwork::Ws);
    let dial_opts = outbound.dial_options();
    let has_explicit_resolver = dial_opts.has_explicit_domain_resolver;
    let server = match physical.endpoint {
        weneed_config_adapter::OutboundServerEndpointPlan::Unix { path, .. } => {
            prepare_unix_physical_server(path, "server.unixPath requires Unix")?
        }
        weneed_config_adapter::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => prepare_physical_endpoint_server(&PhysicalEndpointServerInput {
            address,
            port: *port,
            discovery: discovery.as_ref(),
            dial_options: dial_opts,
            has_explicit_domain_resolver: has_explicit_resolver,
            backend: ctx.resolution_backend.as_ref(),
            selector: &ctx.selector,
            platform: &ctx.platform,
            named_resolver: physical.resolver,
            startup_domain: startup_ws,
        }),
    };
    Ok(server)
}

impl PhysicalDial {
    fn prepare(
        outbound: &OutboundHandlerPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        physical: StreamServer<'_>,
        server: PhysicalServer,
        security: Security,
        purpose: PlatformNetworkPurpose,
    ) -> Result<Arc<Self>, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        let legacy_source = match outbound.send_through() {
            None => None,
            Some(s) if s.prefix().is_some() => return Err(unsupported("sendThrough prefix")),
            Some(s) => match s.address() {
                SendThroughAddressPlan::Ip(ip) => Some(*ip),
                _ => return Err(unsupported("sendThrough must be an IP literal")),
            },
        };
        if !matches!(&server, PhysicalServer::Unix(_)) {
            ctx.platform
                .validate_coverage(&[purpose])
                .map_err(VlessRawPrepareError::Platform)?;
        }
        Ok(Arc::new(Self {
            server,
            platform: ctx.platform.clone(),
            unix_buffers: crate::policy_types::UnixDialBuffers::from_dial_options(
                outbound.dial_options(),
            ),
            legacy_source,
            sources: physical.sources,
            security,
            purpose,
            counters: Arc::clone(&ctx.counters),
        }))
    }

    /// Prepare an ordinary stream endpoint using its physical server and security policy.
    ///
    /// # Errors
    /// Rejects missing servers and unsupported platform socket purposes.
    pub fn prepare_stream(
        outbound: &OutboundHandlerPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        security: super::StreamSecurity,
        purpose: PlatformNetworkPurpose,
    ) -> Result<Arc<Self>, VlessRawPrepareError> {
        let physical =
            outbound
                .protocol()
                .stream_server()
                .ok_or(VlessRawPrepareError::Unsupported(
                    "missing physical stream server",
                ))?;
        let server = physical_server(outbound, physical, ctx)?;
        if !matches!(&server, PhysicalServer::Unix(_))
            && matches!(security, super::StreamSecurity::Reality(_))
        {
            ctx.platform
                .validate_coverage(&[PlatformNetworkPurpose::RealityTcp])
                .map_err(VlessRawPrepareError::Platform)?;
        }
        Self::prepare(
            outbound,
            ctx,
            physical,
            server,
            Security::Stream(security),
            purpose,
        )
    }
}

struct Preparation<'a, 'runtime> {
    outbound: &'a OutboundHandlerPlan,
    proto: NativeEndpointProto<'a>,
    physical: StreamServer<'a>,
    ctx: RawEndpointPrepareContext<'runtime>,
}

impl Preparation<'_, '_> {
    fn physical_dial(
        &self,
        server: PhysicalServer,
        security: Security,
    ) -> Result<Arc<PhysicalDial>, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        let outbound = self.outbound;
        let mkcp = outbound
            .stream()
            .is_some_and(|s| s.network() == StreamNetwork::Mkcp);
        let tcp = self.proto.tcp_purpose(matches!(
            security.kind(),
            crate::vless_raw_state::VlessRawSecurity::Reality
        ));
        let purpose = match &security {
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Security::IntegratedTls => PlatformNetworkPurpose::VlessQuicUdp,
            #[cfg(feature = "transport-mkcp")]
            _ if mkcp => PlatformNetworkPurpose::VlessMkcpUdp,
            _ => tcp,
        };
        if matches!(&server, PhysicalServer::Unix(_))
            && (mkcp || matches!(security, Security::IntegratedTls))
        {
            return Err(unsupported(
                "unixPath supports TCP-stream transports with none, tls, or reality security only",
            ));
        }
        PhysicalDial::prepare(
            outbound,
            &self.ctx,
            self.physical,
            server,
            security,
            purpose,
        )
    }

    fn carrier(
        &self,
        body: RawBodyKind,
        #[cfg(feature = "transport-grpc")] protocol: &'static str,
    ) -> Result<(Arc<PhysicalDial>, Transport), VlessRawPrepareError> {
        let stream = self.outbound.stream();
        if let Some(stream) = stream {
            self.proto.validate(body, stream)?;
        }
        let server = physical_server(self.outbound, self.physical, &self.ctx)?;
        #[cfg(feature = "transport-xhttp")]
        if let Some(stream) = stream.filter(|s| s.network() == StreamNetwork::Xhttp) {
            let (security, xhttp) = super::xhttp_plan::XhttpPlan::prepare(
                self.outbound,
                stream,
                self.proto,
                &self.ctx,
                &server,
                body,
            )?;
            return Ok((
                self.physical_dial(server, security)?,
                Transport::Xhttp(Box::new(xhttp)),
            ));
        }
        let network = stream.map_or(StreamNetwork::Tcp, StreamPlan::network);
        let security = SecurityPlan {
            client: self.ctx.client,
            platform: &self.ctx.platform,
            reality_alpn: super::security_plan::reality_alpn(matches!(
                network,
                StreamNetwork::Ws | StreamNetwork::HttpUpgrade | StreamNetwork::Http1
            )),
            vision: matches!(body, RawBodyKind::Vision | RawBodyKind::VisionEncrypted),
            integrated_tls: network == StreamNetwork::Quic,
            roots: None,
            #[cfg(feature = "transport-xhttp")]
            ech_role: None,
        }
        .prepare(stream.map(StreamPlan::security))?;
        let dial = self.physical_dial(server, security)?;
        let carrier = Transport::prepare(
            self.outbound,
            #[cfg(feature = "transport-grpc")]
            &dial,
            #[cfg(feature = "transport-quic")]
            &self.ctx,
            #[cfg(feature = "transport-grpc")]
            protocol,
        )?;
        Ok((dial, carrier))
    }
}

impl RawEndpoint {
    /// Prepare any supported stream protocol from one validated outbound and its network context.
    ///
    /// # Errors
    /// Returns a preparation error for an incompatible protocol, carrier, or network.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let proto = NativeEndpointProto::parse(outbound)?;
        let physical =
            outbound
                .protocol()
                .stream_server()
                .ok_or(VlessRawPrepareError::Unsupported(
                    "missing physical stream server",
                ))?;
        let body = proto.body()?;
        let protocol = proto.build()?;
        let input = Preparation {
            outbound,
            proto,
            physical,
            ctx,
        };
        let (dial, transport) = input.carrier(
            body,
            #[cfg(feature = "transport-grpc")]
            protocol.label(),
        )?;
        let runtime = input.ctx.runtime;
        let mut endpoint = Self {
            dial,
            body,
            protocol,
            transport,
            ntp_clock: runtime
                .as_ref()
                .map(|services| Arc::clone(services.ntp_clock)),
            mux_pool: None,
            xudp_mux_pool: None,
        };
        #[cfg(any(
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(services) = &runtime {
            #[cfg(feature = "transport-mkcp")]
            if let Some(owner) = services.mkcp {
                endpoint.set_mkcp_driver_owner(owner);
            }
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            if let Some(owner) = services.quic {
                endpoint.set_quic_registry(owner);
            }
            #[cfg(feature = "transport-xhttp")]
            if let Some(owner) = services.xhttp {
                endpoint.set_xhttp_tcp_registry(owner);
            }
        }
        endpoint.initialize_multiplexing(proto, runtime.is_some());
        Ok(endpoint)
    }
}
