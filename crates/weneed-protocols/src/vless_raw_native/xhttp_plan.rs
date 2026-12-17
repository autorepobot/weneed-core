// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! XHTTP upload negotiation, optional independent downloads and their
//! shared trust inputs. HTTP/1 packet mode cannot coexist with streaming.

use super::physical::{PhysicalDial, Security};
use super::prepare::prepare_unix_physical_server;
use super::protocol_plan::NativeEndpointProto;
use super::security_plan::SecurityPlan;
use super::types::{
    PhysicalEndpointServerInput, PhysicalServer, RawEndpointPrepareContext, VlessRawPrepareError,
    prepare_physical_endpoint_server,
};
use super::xhttp_download::{DownloadCarrier, XhttpDownloadEndpoint};
use weneed_tls_certs::ech_client::EchPairRole;
use crate::vless_raw_body::RawBodyKind;
use std::sync::Arc;
use weneed_config_adapter::{
    NativeXhttpDownloadPlan, OutboundHandlerPlan, StreamPlan, StreamSecurityPlan,
};

#[derive(Clone)]
pub(super) enum H1 {
    Stream(Arc<crate::xhttp_h1_outbound::Client>),
    Packet(Arc<crate::xhttp_h1_packet_outbound::Client>),
}

#[derive(Clone)]
pub(super) enum Upload {
    Http1(H1),
    Http2 {
        plan: Arc<crate::xhttp_h2_outbound::UploadPlan>,
        fallback: Option<H1>,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    Http3(Arc<crate::xhttp_h3_outbound::ClientPlan>),
}

#[derive(Clone)]
pub(super) struct XhttpPlan {
    pub(super) upload: Upload,
    pub(super) download: Option<XhttpDownloadEndpoint>,
    pub(super) tcp: Option<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) quic: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
}

struct SplitTrust {
    roots: Option<rustls::RootCertStore>,
    main: Option<EchPairRole>,
    download: Option<EchPairRole>,
}

impl SplitTrust {
    fn new(
        outbound: &OutboundHandlerPlan,
        download: Option<&NativeXhttpDownloadPlan>,
    ) -> Result<Self, VlessRawPrepareError> {
        let shared_roots = match (
            outbound
                .stream()
                .map(weneed_config_adapter::StreamPlan::security),
            download.map(|leg| &leg.security),
        ) {
            (Some(StreamSecurityPlan::Tls(main)), Some(StreamSecurityPlan::Tls(download))) => {
                match (main.raw_client(), download.raw_client()) {
                    (Some(main), Some(download))
                        if !main.insecure()
                            && !download.insecure()
                            && main.trust().is_none()
                            && download.trust().is_none()
                            && main.verify_server_names().is_none()
                            && download.verify_server_names().is_none()
                            && main.root_certificates().is_some()
                            && main.root_certificates() == download.root_certificates()
                            && !main.trust_auto_reload()
                            && !download.trust_auto_reload()
                            && main.client_cert().is_none()
                            && download.client_cert().is_none() =>
                    {
                        Some(
                            weneed_tls_certs::raw_tls_config::read_client_roots(main)
                                .map_err(VlessRawPrepareError::TlsConfiguration)?,
                        )
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let (main_ech_role, dl_ech_role) = {
            let main_has_ech = matches!(
                outbound.stream().map(weneed_config_adapter::StreamPlan::security),
                Some(StreamSecurityPlan::Tls(tls)) if tls.raw_client().is_some_and(|raw| raw.ech().is_some())
            );
            let dl_has_ech = download.is_some_and(|leg| matches!(
                &leg.security,
                StreamSecurityPlan::Tls(tls) if tls.raw_client().is_some_and(|raw| raw.ech().is_some())
            ));
            if download
                .is_some_and(|leg| leg.inherits_main_headers || leg.inherits_main_client_cert)
                && (main_has_ech || dl_has_ech)
            {
                let pair = weneed_tls_certs::ech_client::SharedMainEchIdentity::new();
                (
                    Some(weneed_tls_certs::ech_client::EchPairRole::Main(pair.clone())),
                    Some(weneed_tls_certs::ech_client::EchPairRole::DownloadGate(pair)),
                )
            } else {
                (None, None)
            }
        };
        Ok(Self {
            roots: shared_roots,
            main: main_ech_role,
            download: dl_ech_role,
        })
    }
}

impl XhttpPlan {
    pub(super) fn serialize_admission(&self) -> bool {
        matches!(self.upload, Upload::Http1(H1::Stream(_))) && self.download.is_none()
    }

    pub(super) fn prepare(
        outbound: &OutboundHandlerPlan,
        stream: &StreamPlan,
        proto: NativeEndpointProto<'_>,
        ctx: &RawEndpointPrepareContext<'_>,
        server: &PhysicalServer,
        body: RawBodyKind,
    ) -> Result<(Security, Self), VlessRawPrepareError> {
        let split = SplitTrust::new(outbound, stream.xhttp_download())?;
        let upload = Upload::prepare(
            outbound,
            stream,
            #[cfg(feature = "transport-xhttp-h3")]
            ctx,
            #[cfg(feature = "transport-xhttp-h3")]
            &split,
        )?;
        #[cfg(feature = "transport-xhttp-h3")]
        let integrated_tls = matches!(upload, Upload::Http3(_));
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let integrated_tls = false;
        let download = stream
            .xhttp_download()
            .map(|leg| XhttpDownloadEndpoint::prepare(leg, proto, ctx, server, &split))
            .transpose()?;
        let security = SecurityPlan {
            client: ctx.client,
            platform: &ctx.platform,
            integrated_tls,
            reality_alpn: super::security_plan::reality_alpn(matches!(upload, Upload::Http1(_))),
            roots: split.roots.as_ref(),
            ech_role: split.main,
            vision: matches!(body, RawBodyKind::Vision | RawBodyKind::VisionEncrypted),
        }
        .prepare(Some(stream.security()))?;
        Ok((
            security,
            Self {
                upload,
                download,
                tcp: None,
                #[cfg(feature = "transport-xhttp-h3")]
                quic: None,
            },
        ))
    }
}

impl Upload {
    fn prepare(
        outbound: &OutboundHandlerPlan,
        stream: &StreamPlan,
        #[cfg(feature = "transport-xhttp-h3")] ctx: &RawEndpointPrepareContext<'_>,
        #[cfg(feature = "transport-xhttp-h3")] split: &SplitTrust,
    ) -> Result<Self, VlessRawPrepareError> {
        let h1 = if crate::xhttp_h1_outbound::is_streaming(stream) {
            Some(H1::Stream(Arc::new(
                crate::xhttp_h1_outbound::Client::prepare(stream)?,
            )))
        } else if crate::xhttp_h1_packet_outbound::uses_native_upload(outbound) {
            Some(H1::Packet(Arc::new(
                crate::xhttp_h1_packet_outbound::Client::prepare(stream)?,
            )))
        } else {
            None
        };
        if crate::xhttp_h2_outbound::uses_native_upload(outbound) {
            let plan = Arc::new(crate::xhttp_h2_outbound::UploadPlan::prepare(stream)?);
            return Ok(Self::Http2 { plan, fallback: h1 });
        }
        if let Some(h1) = h1 {
            return Ok(Self::Http1(h1));
        }
        #[cfg(feature = "transport-xhttp-h3")]
        if crate::xhttp_h3_outbound::is_h3(stream) {
            let client = ctx.client.ok_or(VlessRawPrepareError::Configuration(
                "XHTTP/H3 TLS client dependencies required",
            ))?;
            let plan = crate::xhttp_h3_outbound::ClientPlan::prepare_with_quic_limits_and_role(
                outbound,
                stream,
                client,
                split.roots.as_ref(),
                ctx.quic_general,
                ctx.quic_limits,
                split.main.clone(),
            )?;
            return Ok(Self::Http3(Arc::new(plan)));
        }
        Err(VlessRawPrepareError::Unsupported(
            "XHTTP upload transport is unavailable",
        ))
    }
}

impl XhttpDownloadEndpoint {
    fn prepare(
        leg: &NativeXhttpDownloadPlan,
        proto: NativeEndpointProto<'_>,
        ctx: &RawEndpointPrepareContext<'_>,
        server: &PhysicalServer,
        split: &SplitTrust,
    ) -> Result<Self, VlessRawPrepareError> {
        use weneed_config_adapter::{NativeXhttpPlan, XhttpHttpVersion as Version};
        let unsupported = VlessRawPrepareError::Unsupported;
        let dl_platform = ctx
            .download_platform
            .clone()
            .unwrap_or_else(|| ctx.platform.clone());
        let version = match leg.transport.native() {
            Some(NativeXhttpPlan::Outbound { version, .. }) => Some(version),
            Some(NativeXhttpPlan::Negotiated { .. }) => None,
            _ => return Err(unsupported("download requires a native XHTTP version")),
        };
        let managed = match version {
            Some(Version::H1) => DownloadCarrier::Http1(Arc::new(
                crate::xhttp_h1_outbound::DownloadPlan::prepare(leg)?,
            )),
            Some(Version::H2) => DownloadCarrier::Http2(Arc::new(
                crate::xhttp_h2_outbound::DownloadPlan::prepare(leg)?,
            )),
            None => DownloadCarrier::Negotiated {
                h1: Arc::new(crate::xhttp_h1_outbound::DownloadPlan::prepare(leg)?),
                h2: Arc::new(crate::xhttp_h2_outbound::DownloadPlan::prepare(leg)?),
            },
            #[cfg(feature = "transport-xhttp-h3")]
            Some(Version::H3) => {
                dl_platform
                    .validate_coverage(&[crate::PlatformNetworkPurpose::VlessQuicUdp])
                    .map_err(VlessRawPrepareError::Platform)?;
                let client = ctx.client.ok_or(VlessRawPrepareError::Configuration(
                    "XHTTP/H3 TLS client dependencies required",
                ))?;
                let plan =
                    crate::xhttp_h3_outbound::DownloadPlan::prepare_with_quic_limits_and_role(
                        leg,
                        client,
                        split.roots.as_ref(),
                        ctx.quic_general,
                        ctx.quic_limits,
                        split.download.clone(),
                    )?;
                DownloadCarrier::Http3(Arc::new(plan))
            }
            #[cfg(not(feature = "transport-xhttp-h3"))]
            Some(Version::H3) => {
                return Err(unsupported("XHTTP/H3 download transport is unavailable"));
            }
        };
        let separate_server = match &leg.endpoint {
            weneed_config_adapter::OutboundServerEndpointPlan::Unix { path, .. } => Some(
                prepare_unix_physical_server(path, "XHTTP download server.unixPath requires Unix")?,
            ),
            _ if leg.shares_main_target => None,
            weneed_config_adapter::OutboundServerEndpointPlan::Tcp {
                address,
                port,
                discovery,
            } => Some(prepare_physical_endpoint_server(
                &PhysicalEndpointServerInput {
                    address,
                    port: *port,
                    discovery: discovery.as_ref(),
                    dial_options: &leg.dial_options,
                    has_explicit_domain_resolver: leg.has_explicit_domain_resolver,
                    backend: ctx.resolution_backend.as_ref(),
                    selector: &ctx.selector,
                    platform: &dl_platform,
                    named_resolver: leg.resolver,
                    startup_domain: false,
                },
            )),
        };
        let download_is_unix = leg.endpoint.is_unix();
        let tcp = version != Some(Version::H3);
        let purpose = proto.tcp_purpose(matches!(leg.security, StreamSecurityPlan::Reality(_)));
        if tcp && !download_is_unix {
            dl_platform
                .validate_coverage(&[purpose])
                .map_err(VlessRawPrepareError::Platform)?;
        }
        let security = SecurityPlan {
            client: ctx.client,
            platform: &dl_platform,
            reality_alpn: super::security_plan::reality_alpn(version == Some(Version::H1)),
            vision: false,
            integrated_tls: !tcp,
            roots: split.roots.as_ref(),
            ech_role: split.download.clone(),
        }
        .prepare(Some(&leg.security))?;
        // H3 has its own TLS carrier. Only a TCP leg without a TLS
        // client needs the explicit missing-ECH check at reservation.
        let non_tls_ech_gate = match &split.download {
            Some(weneed_tls_certs::ech_client::EchPairRole::DownloadGate(gate))
                if tcp
                    && !matches!(
                        security.kind(),
                        crate::vless_raw_state::VlessRawSecurity::Tls
                    ) =>
            {
                Some(gate.clone())
            }
            _ => None,
        };
        let dl_unix_buffers =
            crate::policy_types::UnixDialBuffers::from_dial_options(&leg.dial_options);
        Ok(XhttpDownloadEndpoint {
            inherit_target: separate_server.is_none(),
            dial: PhysicalDial {
                server: separate_server.unwrap_or_else(|| server.clone()),
                platform: dl_platform,
                unix_buffers: dl_unix_buffers,
                legacy_source: None,
                sources: leg.sources,
                security,
                purpose,
                counters: Arc::clone(&ctx.counters),
            },
            managed,
            non_tls_ech_gate,
        })
    }
}
