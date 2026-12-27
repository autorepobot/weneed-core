// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary XHTTP requests over a host-owned QUIC carrier.

use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker, ready};

use bytes::{Buf, Bytes};
use http::{HeaderValue, Request, StatusCode, Version, header::ACCEPT_ENCODING};
use rustls::{RootCertStore, pki_types::ServerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use weneed_config_adapter::{
    Int32Range, NativeXhttpHeaderLimits, OutboundHandlerPlan, OutboundProtocolPlan, StreamPlan,
    StreamSecurityPlan, TlsPlan, XhttpMode, XhttpPlan,
};
use weneed_h3_transport::{h3, h3_quinn};

use crate::vless_quic::StreamReservation;
use crate::vless_quic::client::{
    Client, ClientRegistry, Dial, DialCandidate, H3PacketWriter, prioritize_winning_candidate,
};
use crate::vless_raw_native::{ReservedDownload, VlessRawPrepareError};
use crate::vless_raw_state::{VlessRawFailure, VlessRawPhase};
use weneed_xhttp::xhttp_client_request::{
    PreparedRequestSet, XhttpClientMode, XhttpDownloadStream,
    materialize_stream_template_with_version, prepare_requests, resolve_fetch_headers,
};
use weneed_xhttp::xhttp_packet_encode::{PreparedRequest, prepare_native_packet, request_fits_header_budget};
use weneed_xhttp::xhttp_h3_config::{
    H3_RESPONSE_BODY_DRAIN_CAP, H3ClientEndpointPlan, native_h3_transport_config,
};
use weneed_xhttp::xhttp_packet_pipeline::{Direction, PacketFlight, PacketFlights, PostPacing, PostStart};
use weneed_xhttp::xhttp_packet_request::{
    NativePacketLayout, PacketHttpEndpoint, PacketHttpScheme, PacketRequestTemplate,
    SystemPacketRequestRandom, XhttpStreamRequestKind, XhttpStreamRequestTemplate,
};
use crate::{CoreVlessClientConfig, PathLease};
use crate::xhttp_post_response::{FinalResponse, Half};

pub type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type SendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type Operation<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;
const DEFAULT_H3_PACKET_DEPTH: NonZeroUsize = NonZeroUsize::MIN.saturating_add(29);

pub fn is_h3(stream: &StreamPlan) -> bool {
    stream.xhttp().is_some()
        && matches!(stream.security(), StreamSecurityPlan::Tls(tls) if tls.has_h3_capability())
}

pub fn has_h3_download(stream: &StreamPlan) -> bool {
    stream.xhttp_download().is_some_and(|leg| {
        matches!(
            leg.transport.native(),
            Some(weneed_config_adapter::NativeXhttpPlan::Outbound {
                version: weneed_config_adapter::XhttpHttpVersion::H3,
                ..
            })
        )
    })
}

pub struct ClientPlan {
    carrier: Arc<Client>,
    split_across_connections: bool,
    mode: XhttpClientMode,
    requests: PreparedRequestSet,
    packet_interval: Int32Range,
    packet_depth: NonZeroUsize,
}

impl ClientPlan {
    /// Prepares an XHTTP/H3 client plan with default QUIC settings.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the outbound or stream plan is invalid.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        stream: &StreamPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic(
            outbound,
            stream,
            client,
            shared_roots,
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
        )
    }

    /// Prepares an XHTTP/H3 client plan with explicit general QUIC settings.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the outbound or stream plan is invalid.
    pub fn prepare_with_quic(
        outbound: &OutboundHandlerPlan,
        stream: &StreamPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic_and_role(outbound, stream, client, shared_roots, quic, None)
    }

    /// Prepares an XHTTP/H3 client plan with explicit QUIC settings and optional ECH pair role.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the outbound or stream plan is invalid.
    pub fn prepare_with_quic_and_role(
        outbound: &OutboundHandlerPlan,
        stream: &StreamPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        role: Option<weneed_tls_certs::ech_client::EchPairRole>,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic_limits_and_role(
            outbound,
            stream,
            client,
            shared_roots,
            quic,
            weneed_config_adapter::GeneralQuicLimits::default(),
            role,
        )
    }

    /// Prepares an XHTTP/H3 client plan with explicit QUIC settings, limits, and ECH pair role.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the outbound or stream plan is invalid.
    pub fn prepare_with_quic_limits_and_role(
        outbound: &OutboundHandlerPlan,
        stream: &StreamPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        role: Option<weneed_tls_certs::ech_client::EchPairRole>,
    ) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let fallback_address = match outbound.protocol() {
            protocol @ (OutboundProtocolPlan::Vless(_)
            | OutboundProtocolPlan::Trojan(_)
            | OutboundProtocolPlan::Vmess(_)
            | OutboundProtocolPlan::Shadowsocks(_)) => protocol
                .stream_server()
                .and_then(|server| server.endpoint.network())
                .map(|(address, _)| address)
                .ok_or_else(|| invalid("XHTTP/H3 requires TCP endpoint"))?,
            _ => return Err(invalid("XHTTP/H3 requires VLESS, Trojan, VMess, or Shadowsocks")),
        };
        let (Some(xhttp), StreamSecurityPlan::Tls(tls)) = (stream.xhttp(), stream.security())
        else {
            return Err(invalid("XHTTP/H3 requires ordinary TLS"));
        };
        let skeleton = tls
            .clone()
            .into_h3_outbound()
            .map_err(|_| invalid("XHTTP/H3 requires h3 and a verified TLS server name"))?;
        let plan = H3ClientEndpointPlan::from_h3_outbound_address(&skeleton, xhttp, fallback_address)
            .map_err(|_| invalid("invalid XHTTP/H3 HTTP authority"))?;
        let headers = resolve_fetch_headers(xhttp)
            .map_err(|_| invalid("invalid XHTTP/H3 request headers"))?;
        let (mode, requests) = prepare_requests(xhttp, plan.endpoint().clone(), headers, false)
            .map_err(|_| invalid("invalid XHTTP/H3 request settings"))?;
        let split_across_connections = matches!(
            xhttp.native(),
            Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. }) if xmux.split_across_connections
        );
        let requests_per_flow = if mode == XhttpClientMode::StreamOne
            || stream.xhttp_download().is_some()
            || split_across_connections
        {
            1
        } else {
            2
        };
        let carrier = Self::carrier_with_limits(
            tls,
            plan.server_name(),
            xhttp,
            client,
            shared_roots,
            requests_per_flow,
            quic,
            quic_limits,
            role,
        )?;
        Ok(Self {
            carrier: Arc::new(carrier),
            split_across_connections,
            mode,
            requests,
            packet_interval: xhttp.stream_up().min_posts_interval_ms(),
            packet_depth: if xhttp.native().is_none() {
                NonZeroUsize::MIN
            } else {
                xhttp
                    .packet_pipeline_depth()
                    .and_then(|depth| NonZeroUsize::new(depth.get() as usize))
                    .unwrap_or(DEFAULT_H3_PACKET_DEPTH)
            },
        })
    }

    #[allow(clippy::too_many_arguments, reason = "explicit client transport + QUIC limits + ECH pairing wiring")]
    fn carrier_with_limits(
        tls: &TlsPlan,
        name: &str,
        xhttp: &XhttpPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        requests_per_flow: u32,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        role: Option<weneed_tls_certs::ech_client::EchPairRole>,
    ) -> Result<Client, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        if let Some(raw) = tls.raw_client() {
            weneed_tls_certs::client_tls_verifier::effective_client_server_name(raw, None)
                .map_err(VlessRawPrepareError::TlsConfiguration)?;
        } else {
            ServerName::try_from(name).map_err(|_| invalid("invalid XHTTP/H3 TLS server name"))?;
        }
        let (tls_config, tls_meta) = if let Some(raw) = tls.raw_client() {
            let prepared = if let Some(roots) = shared_roots {
                weneed_tls_certs::raw_tls_config::prepared_client_with_roots_meta(raw, roots)
            } else {
                weneed_tls_certs::raw_tls_config::prepared_client_meta(raw)
            }
            .map_err(VlessRawPrepareError::TlsConfiguration)?;
            let meta = prepared.session_template();
            (Arc::unwrap_or_clone(prepared.config), Some(meta))
        } else {
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(client.crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| invalid("invalid XHTTP/H3 TLS provider"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::clone(client.fallback_verifier()))
                .with_no_client_auth();
            (cfg, None)
        };
        let (mut transport_cfg, window_cost) = native_h3_transport_config(xhttp, quic, quic_limits);
        if tls.raw_client().is_some_and(|raw| {
            raw.fingerprint() == Some(weneed_config_adapter::BrowserFingerprint::Chrome133)
        }) {
            transport_cfg.chrome_parrot(true);
        }
        let transport = Arc::new(transport_cfg);
        let quic_ech = if let Some(raw) = tls.raw_client() {
            weneed_tls_certs::ech_client::PreparedClientEch::prepare_raw(raw, shared_roots, true, false)
                .map_err(VlessRawPrepareError::TlsConfiguration)?
                .map(|e| match &role {
                    Some(r) => e.with_role(r.clone()),
                    None => e,
                })
                .or_else(|| role.clone().map(weneed_tls_certs::ech_client::PreparedClientEch::gate_only))
                .map(|e| {
                    crate::vless_quic::client::QuicEchConfig::h3(
                        e,
                        Arc::new(tls_config.clone()),
                        Arc::clone(&transport),
                    )
                })
        } else {
            role.map(|r| {
                crate::vless_quic::client::QuicEchConfig::h3(
                    weneed_tls_certs::ech_client::PreparedClientEch::gate_only(r),
                    Arc::new(tls_config.clone()),
                    Arc::clone(&transport),
                )
            })
        };
        let mut config = weneed_h3_transport::tls::client_config_from_tls(tls_config)
            .map_err(|_| invalid("invalid XHTTP/H3 QUIC TLS configuration"))?;
        config.transport_config(transport);
        let memory_cost = if config.is_chrome_parrot() {
            xhttp.native_quic().map_or_default(|plan| plan.windows)
                .proxy_windows(false, quic_limits)
                .reservation(true, weneed_config_adapter::QuicDatagrams::Disabled)
        } else {
            window_cost
        };
        let mut carrier = Client::h3_with_ech(config, name.to_owned(), quic_ech)
            .with_tls_meta(tls_meta)
            .with_quic_general(quic)
            .with_memory_cost(memory_cost);
        if let Some(hopping) = xhttp.native_quic().and_then(|q| q.hopping.clone()) {
            carrier = carrier.with_hopping(Some(hopping));
        }
        if let Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. }) = xhttp.native()
        {
            carrier = carrier.with_h3_xmux(xmux, requests_per_flow);
        }
        Ok(carrier)
    }

    /// Dials one logical XHTTP/H3 session and returns its I/O stream and path lease.
    ///
    /// # Errors
    ///
    /// Returns a typed VLESS raw failure if carrier reservation, stream setup, or download opening fails.
    pub async fn dial(
        &self,
        registry: &Arc<ClientRegistry>,
        dial: &Dial<'_>,
        independent: Option<ReservedDownload<'_>>,
    ) -> Result<(ClientIo, PathLease), VlessRawFailure> {
        self.dial_candidates(registry, dial, &[], independent).await
    }

    /// Dials one logical XHTTP/H3 session across family-interleaved candidates using QUIC Happy Eyeballs.
    ///
    /// # Errors
    ///
    /// Returns a typed VLESS raw failure if carrier reservation, stream setup, or download opening fails.
    pub async fn dial_candidates(
        &self,
        registry: &Arc<ClientRegistry>,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
        independent: Option<ReservedDownload<'_>>,
    ) -> Result<(ClientIo, PathLease), VlessRawFailure> {
        let ordered = self.carrier.order_candidates(dial, candidates);
        let packet = self.mode == XhttpClientMode::PacketUp;
        if self.split_across_connections {
            debug_assert!(independent.is_none());
            return Box::pin(self.carrier.with_h3_pair_candidates(
                registry,
                dial,
                &ordered,
                packet,
                async |upload, download| {
                    let lease = upload.lease().clone();
                    let io = Box::pin(self.open(
                        upload,
                        Some(download),
                        None,
                        registry,
                        dial,
                        &ordered,
                    ))
                    .await?;
                    Ok((io, lease))
                },
            ))
            .await;
        }
        Box::pin(self.carrier.with_parent_mode_ordered(
            registry,
            dial,
            &ordered,
            packet,
            async |parent| {
                let lease = parent.lease().clone();
                let io = Box::pin(self.open(parent, None, independent, registry, dial, &ordered))
                    .await?;
                Ok((io, lease))
            },
        ))
        .await
    }

    fn stage_packet_preflight(
        &self,
        id: &str,
        random: &mut SystemPacketRequestRandom,
        sender: &Sender,
    ) -> Result<Option<(NativeXhttpHeaderLimits, usize, Box<NativePacketLayout>)>, VlessRawFailure> {
        let PreparedRequestSet::PacketUp {
            upload,
            max_payload_bytes,
            ..
        } = &self.requests
        else {
            return Ok(None);
        };
        let budget = upload.header_limits().unwrap_or(NativeXhttpHeaderLimits {
            application: 8192,
            protocol: 16_384,
        });
        let maximum = if upload.carries_payload_in_headers() {
            (*max_payload_bytes).min(budget.application as usize)
        } else {
            *max_payload_bytes
        };
        let first = upload
            .freeze_native_layout(id, 0, maximum, random)
            .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &io::Error::other(error)))?;
        fit_packet(&first, &[0], budget, sender)
            .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &error))?;
        Ok(Some((budget, maximum, Box::new(first))))
    }

    async fn open_packet_upload(
        &self,
        inputs: OpenLegInputs<'_, '_>,
        upload: &Arc<PacketRequestTemplate>,
        download: &XhttpStreamRequestTemplate,
        preflight: (NativeXhttpHeaderLimits, usize, Box<NativePacketLayout>),
        random: &mut SystemPacketRequestRandom,
    ) -> io::Result<(Option<RecvStream>, Upload, PostResponse)> {
        let OpenLegInputs {
            id,
            mut sender,
            mut independent,
            parent,
            download_parent,
            needs_h3_download,
            trace,
            download_trace,
            registry,
            dial,
            ordered_candidates,
        } = inputs;
        let (budget, maximum, first) = preflight;
        let download = if needs_h3_download {
            let download_sender = independent.as_mut().unwrap_or(&mut sender);
            Some(
                open_get(
                    download_sender,
                    download_parent.as_mut().unwrap_or(&mut *parent),
                    download,
                    &id,
                    random,
                    download_trace,
                )
                .await?,
            )
        } else {
            None
        };
        let mut first_slot = parent.take_h3_packet_writer();
        let writer = first_slot.as_mut().map(H3PacketWriter::split_writer);
        let upload = Upload::Packets(Box::new(PacketUpload {
            template: Arc::clone(upload),
            id,
            next: 0,
            writer,
            first_slot,
            owner: None,
            redial: PacketDial {
                carrier: Arc::clone(&self.carrier),
                registry: Arc::downgrade(registry),
                platform: dial.platform.clone(),
                remote: parent.remote(),
                detour_domain: dial.detour_domain.clone(),
                source: parent.source(),
                candidates: prioritize_winning_candidate(ordered_candidates, parent.candidate()),
                scope: Some(parent.lease().scope()),
                cancel: dial.cancel.clone(),
            },
            sender,
            max_payload_bytes: maximum,
            budget,
            first_packet: Some(first),
            pacing: Arc::new(PostPacing::new(self.packet_interval)),
            trace,
        }));
        Ok((download, upload, PostResponse::Inactive))
    }

    async fn open_stream_legs(
        &self,
        inputs: OpenLegInputs<'_, '_>,
        random: &mut SystemPacketRequestRandom,
    ) -> io::Result<(Option<RecvStream>, Upload, PostResponse)> {
        let OpenLegInputs {
            id,
            mut sender,
            mut independent,
            parent,
            download_parent,
            needs_h3_download,
            trace,
            download_trace,
            ..
        } = inputs;
        match &self.requests {
            PreparedRequestSet::StreamUp { upload, download } => {
                let download = if needs_h3_download {
                    let download_sender = independent.as_mut().unwrap_or(&mut sender);
                    Some(
                        open_get(
                            download_sender,
                            download_parent.as_mut().unwrap_or(&mut *parent),
                            download,
                            &id,
                            random,
                            download_trace,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let request = stream_request(upload, &id, random)?;
                check_stream_head_budget(
                    upload,
                    &request,
                    &sender,
                    "XHTTP/H3 stream-up head exceeds a header limit",
                )?;
                parent.submit_h3_request();
                let (upload, receive) = StreamUpload::split(
                    send_request(&mut sender, request, trace, "stream-post").await?,
                    trace,
                );
                let post = PostResponse::Pending(
                    Box::pin(drain_upload_response(receive, trace, "stream-post")),
                    Arc::new(PostWaiters::default()),
                );
                Ok((download, Upload::Stream(Box::new(upload)), post))
            }
            PreparedRequestSet::StreamOne(template) => {
                let request = stream_request(template, "", random)?;
                check_stream_head_budget(
                    template,
                    &request,
                    &sender,
                    "XHTTP/H3 stream-one head exceeds a header limit",
                )?;
                parent.submit_h3_request();
                let (upload, recv) = StreamUpload::split(
                    send_request(&mut sender, request, trace, "duplex").await?,
                    trace,
                );
                Ok((Some(recv), Upload::Stream(Box::new(upload)), PostResponse::Inactive))
            }
            PreparedRequestSet::PacketUp { .. } => {
                Err(io::Error::other("unexpected packet-up request in stream leg opener"))
            }
        }
    }

    async fn open_independent_download(
        &self,
        parent: &StreamReservation,
        external: ReservedDownload<'_>,
        id: &str,
        dial: &Dial<'_>,
    ) -> Result<(ReadState, bool), VlessRawFailure> {
        self.carrier.check_parent_identity(parent, None)?;
        let (reader, dedicated): (XhttpDownloadStream, bool) = match external {
            ReservedDownload::Http3 {
                plan,
                registry,
                dial,
                candidates,
                facts,
            } => {
                let reader = Box::pin(plan.dial_paired_candidates(
                    registry, &dial, &candidates, id, Some(parent),
                ))
                .await?;
                reader.observe_parent(&facts);
                (Box::new(reader), false)
            }
            download => Box::pin(download.open_with_kind(id, dial.deadline, dial.cancel)).await?,
        };
        Ok((ReadState::External(reader), dedicated))
    }

    async fn open(
        &self,
        mut parent: StreamReservation,
        mut download_parent: Option<StreamReservation>,
        external: Option<ReservedDownload<'_>>,
        registry: &Arc<ClientRegistry>,
        dial: &Dial<'_>,
        ordered_candidates: &[DialCandidate],
    ) -> Result<ClientIo, VlessRawFailure> {
        let sender = parent.h3_sender()?;
        let trace = Trace::new(self.mode, &parent);
        let download_trace = download_parent
            .as_ref()
            .map_or(trace, |parent| trace.on_connection(parent));
        let independent = download_parent
            .as_ref()
            .map(StreamReservation::h3_sender)
            .transpose()?;
        let mut random = SystemPacketRequestRandom::new();
        let id = match &self.requests {
            PreparedRequestSet::PacketUp { upload, .. } => upload.generate_session_id(&mut random),
            PreparedRequestSet::StreamUp { upload, .. } => upload.generate_session_id(&mut random),
            PreparedRequestSet::StreamOne(_) => Ok(String::new()),
        }
        .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &io::Error::other(error)))?;
        let packet_preflight = self.stage_packet_preflight(&id, &mut random, &sender)?;
        let (external, dedicated) = match external {
            Some(download) => {
                let (reader, h1) =
                    Box::pin(self.open_independent_download(&parent, download, &id, dial)).await?;
                (Some(reader), h1)
            }
            None => (None, false),
        };
        let needs_h3_download = external.is_none();
        let same_parent_download = needs_h3_download && download_parent.is_none();
        let flights = (self.mode == XhttpClientMode::PacketUp).then(|| PacketFlights::new(self.packet_depth));
        let mut session = crate::vless_raw_io::XhttpSessionMetadata::new(self.mode, &id, flights.clone());
        session.dedicated_h1 = dedicated;
        let inputs = OpenLegInputs {
            id,
            sender,
            independent,
            parent: &mut parent,
            download_parent: &mut download_parent,
            needs_h3_download,
            trace,
            download_trace,
            registry,
            dial,
            ordered_candidates,
        };
        let (recv, mut upload, post) = match &self.requests {
            PreparedRequestSet::PacketUp {
                upload, download, ..
            } => {
                let Some(preflight) = packet_preflight else {
                    return Err(VlessRawFailure::new(
                        VlessRawPhase::Connect,
                        crate::vless_raw_state::VlessRawFailureKind::Internal,
                    ));
                };
                self.open_packet_upload(inputs, upload, download, preflight, &mut random)
                    .await
            }
            PreparedRequestSet::StreamUp { .. } | PreparedRequestSet::StreamOne(_) => {
                self.open_stream_legs(inputs, &mut random).await
            }
        }
        .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &error))?;
        let role = if matches!(self.mode, XhttpClientMode::StreamOne) {
            "duplex"
        } else {
            "download"
        };
        let download = if let Some(reader) = external {
            Reader::new(reader)
        } else if let Some(recv) = recv {
            Reader::h3(recv, download_trace, role)
        } else {
            return Err(VlessRawFailure::new(
                VlessRawPhase::Connect,
                crate::vless_raw_state::VlessRawFailureKind::Internal,
            ));
        };
        let parent = parent.opened();
        let primary = if let Upload::Packets(upload) = &mut upload
            && upload.writer.is_some()
            && !same_parent_download
        {
            upload.owner = Some(parent);
            None
        } else {
            Some(parent)
        };
        Ok(ClientIo {
            session,
            download,
            download_finished: false,
            response_close: FinalResponse::default(),
            upload: WriteState::Ready(upload),
            post,
            flights,
            primary,
            download_parent: download_parent.map(StreamReservation::opened),
        })
    }
}

struct OpenLegInputs<'a, 'b> {
    id: String,
    sender: Sender,
    independent: Option<Sender>,
    parent: &'a mut StreamReservation,
    download_parent: &'a mut Option<StreamReservation>,
    needs_h3_download: bool,
    trace: Trace,
    download_trace: Trace,
    registry: &'a Arc<ClientRegistry>,
    dial: &'a Dial<'b>,
    ordered_candidates: &'a [DialCandidate],
}

fn check_stream_head_budget(
    template: &XhttpStreamRequestTemplate,
    request: &Request<()>,
    sender: &Sender,
    message: &'static str,
) -> io::Result<()> {
    if let Some(budget) = template.header_limits()
        && !request_fits_header_budget(request, budget, sender.peer_max_field_section_size())
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
    }
    Ok(())
}

pub struct DownloadPlan {
    carrier: Client,
    template: XhttpStreamRequestTemplate,
    mode: XhttpClientMode,
}

impl DownloadPlan {
    /// Prepares an independent XHTTP/H3 download plan with default QUIC settings.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the download leg is invalid.
    pub fn prepare(
        leg: &weneed_config_adapter::NativeXhttpDownloadPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic(
            leg,
            client,
            shared_roots,
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
        )
    }

    /// Prepares an independent XHTTP/H3 download plan with explicit general QUIC settings.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the download leg is invalid.
    pub fn prepare_with_quic(
        leg: &weneed_config_adapter::NativeXhttpDownloadPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic_and_role(leg, client, shared_roots, quic, None)
    }

    /// Prepares an independent XHTTP/H3 download plan with explicit QUIC settings and ECH role.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the download leg is invalid.
    pub fn prepare_with_quic_and_role(
        leg: &weneed_config_adapter::NativeXhttpDownloadPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        role: Option<weneed_tls_certs::ech_client::EchPairRole>,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic_limits_and_role(
            leg,
            client,
            shared_roots,
            quic,
            weneed_config_adapter::GeneralQuicLimits::default(),
            role,
        )
    }

    /// Prepares an independent XHTTP/H3 download plan with explicit QUIC settings, limits, and ECH role.
    ///
    /// # Errors
    ///
    /// Returns a configuration or TLS preparation error if the download leg is invalid.
    pub fn prepare_with_quic_limits_and_role(
        leg: &weneed_config_adapter::NativeXhttpDownloadPlan,
        client: &CoreVlessClientConfig,
        shared_roots: Option<&RootCertStore>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        role: Option<weneed_tls_certs::ech_client::EchPairRole>,
    ) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let StreamSecurityPlan::Tls(tls) = &leg.security else {
            return Err(invalid("XHTTP/H3 download requires ordinary TLS"));
        };
        let plan = tls
            .clone()
            .into_h3_outbound()
            .map_err(|_| invalid("XHTTP/H3 download requires h3 and a verified TLS server name"))?;
        let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::H3, leg.transport.host())
            .map_err(|_| invalid("invalid XHTTP/H3 download authority"))?;
        let (mode, kind) = match leg.transport.mode() {
            XhttpMode::StreamUp => (
                XhttpClientMode::StreamUp,
                XhttpStreamRequestKind::StreamDown,
            ),
            XhttpMode::PacketUp => (
                XhttpClientMode::PacketUp,
                XhttpStreamRequestKind::PacketDown,
            ),
            _ => return Err(invalid("unexpected H3 download request mode")),
        };
        let headers = resolve_fetch_headers(&leg.transport)
            .map_err(|_| invalid("invalid XHTTP/H3 download headers"))?;
        let template =
            XhttpStreamRequestTemplate::from_xhttp(&leg.transport, kind, endpoint, headers)
                .map_err(|_| invalid("invalid XHTTP/H3 download request"))?;
        Ok(Self {
            mode,
            template,
            carrier: ClientPlan::carrier_with_limits(
                tls,
                plan.server_name(),
                &leg.transport,
                client,
                shared_roots,
                1,
                quic,
                quic_limits,
                role,
            )?,
        })
    }

    /// Opens an independent XHTTP/H3 download stream for the given session identifier.
    ///
    /// # Errors
    ///
    /// Returns a typed VLESS raw failure if carrier reservation or the GET request fails.
    pub async fn dial(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        session: &str,
    ) -> Result<DownloadIo, VlessRawFailure> {
        self.dial_paired_candidates(registry, dial, &[], session, None)
            .await
    }

    /// Opens an independent XHTTP/H3 download stream across family-interleaved candidates.
    ///
    /// # Errors
    ///
    /// Returns a typed VLESS raw failure if carrier reservation or the GET request fails.
    pub async fn dial_candidates(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
        session: &str,
    ) -> Result<DownloadIo, VlessRawFailure> {
        self.dial_paired_candidates(registry, dial, candidates, session, None)
            .await
    }

    async fn dial_paired_candidates(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
        session: &str,
        main: Option<&StreamReservation>,
    ) -> Result<DownloadIo, VlessRawFailure> {
        let mut ordered = self.carrier.order_candidates(dial, candidates);
        if let Some(main_parent) = main {
            let winner = main_parent.candidate();
            if ordered.contains(&winner) {
                ordered = prioritize_winning_candidate(&ordered, winner);
            }
        }
        self.carrier
            .with_parent_mode_ordered(registry, dial, &ordered, false, async |mut parent| {
                // A pooled connection can predate an ECH retry or key change.
                // Validate both selected parents before submitting a GET.
                self.carrier.check_parent_identity(&parent, main)?;
                let mut sender = parent.h3_sender()?;
                let trace = Trace::new(self.mode, &parent);
                let recv = open_get(
                    &mut sender,
                    &mut parent,
                    &self.template,
                    session,
                    &mut SystemPacketRequestRandom::new(),
                    trace,
                )
                .await
                .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &error))?;
                Ok(DownloadIo {
                    reader: Reader::h3(recv, trace, "download"),
                    parent: parent.opened(),
                })
            })
            .await
    }
}

fn stream_request(
    template: &XhttpStreamRequestTemplate,
    id: &str,
    random: &mut SystemPacketRequestRandom,
) -> io::Result<Request<()>> {
    materialize_stream_template_with_version(template, id, random, Version::HTTP_3)
        .map_err(io::Error::other)
}

async fn open_get(
    sender: &mut Sender,
    slot: &mut StreamReservation,
    template: &XhttpStreamRequestTemplate,
    id: &str,
    random: &mut SystemPacketRequestRandom,
    trace: Trace,
) -> io::Result<RecvStream> {
    let mut request = stream_request(template, id, random)?;
    request
        .headers_mut()
        .entry(ACCEPT_ENCODING)
        .or_insert(HeaderValue::from_static("identity"));
    if let Some(budget) = template.header_limits()
        && !request_fits_header_budget(&request, budget, sender.peer_max_field_section_size())
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "XHTTP/H3 download head exceeds a header limit"));
    }
    slot.submit_h3_get();
    let stream = send_request(sender, request, trace, "download").await?;
    finish_get(stream).await
}

async fn finish_get(stream: RequestStream) -> io::Result<RecvStream> {
    let (mut send, recv) = stream.split();
    weneed_h3_transport::client::finish_bodyless_request(&mut send)
        .await
        .map_err(stream_error)?;
    // A peer may defer its response headers until the VLESS request arrives.
    Ok(recv)
}

async fn send_request(
    sender: &mut Sender,
    request: Request<()>,
    trace: Trace,
    role: &str,
) -> io::Result<RequestStream> {
    let method = request.method().clone();
    let stream = sender.send_request(request).await.map_err(stream_error)?;
    trace.event("request", role, stream.id().into_inner(), method.as_str());
    Ok(stream)
}

async fn receive_head(recv: &mut RecvStream, trace: Trace, role: &str) -> io::Result<()> {
    let response = recv.recv_response().await.map_err(stream_error)?;
    check_response(response.status(), trace, role, recv.id().into_inner())
}

fn check_response(status: StatusCode, trace: Trace, role: &str, id: u64) -> io::Result<()> {
    trace.event("response", role, id, status.as_str());
    if status != StatusCode::OK {
        return Err(io::Error::other(ResponseStatus(status)));
    }
    Ok(())
}

async fn drain_upload_response(mut recv: RecvStream, trace: Trace, role: &str) -> io::Result<()> {
    receive_head(&mut recv, trace, role).await?;
    drain_upload_body(recv).await
}

async fn drain_upload_body(mut recv: RecvStream) -> io::Result<()> {
    let mut received = 0usize;
    while let Some(data) = recv.recv_data().await.map_err(stream_error)? {
        received = received.saturating_add(data.remaining());
        if received > H3_RESPONSE_BODY_DRAIN_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP/H3 upload response too large",
            ));
        }
    }
    Ok(())
}

fn stream_error(error: h3::error::StreamError) -> io::Error {
    io::Error::other(error)
}

#[derive(Debug)]
pub struct ResponseStatus(pub StatusCode);

impl std::fmt::Display for ResponseStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XHTTP/H3 received HTTP {}", self.0)
    }
}

impl std::error::Error for ResponseStatus {}

#[derive(Clone, Copy)]
struct Trace {
    id: Option<u64>,
    mode: &'static str,
    local_port: u16,
    connection: usize,
}

impl Trace {
    fn new(mode: XhttpClientMode, parent: &StreamReservation) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: (std::env::var_os("WENEED_XHTTP_H3_TRACE").is_some_and(|value| value == "1"))
                .then(|| NEXT.fetch_add(1, Ordering::Relaxed)),
            mode: match mode {
                XhttpClientMode::PacketUp => "packet-up",
                XhttpClientMode::StreamUp => "stream-up",
                XhttpClientMode::StreamOne => "stream-one",
            },
            local_port: parent.local_port(),
            connection: parent.connection_id(),
        }
    }

    fn on_connection(self, parent: &StreamReservation) -> Self {
        Self {
            local_port: parent.local_port(),
            connection: parent.connection_id(),
            ..self
        }
    }

    fn event(self, event: &str, role: &str, stream: u64, value: &str) {
        if let Some(id) = self.id {
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr().lock(),
                "WENEED_XHTTP_H3|{event}|{id}|{}|h3|{}|{stream}|{role}|{value}|{}",
                self.mode,
                self.local_port,
                self.connection,
            );
        }
    }
}

struct StreamUpload {
    stream: SendStream,
    stream_id: u64,
    trace: Trace,
    finished: bool,
}

impl StreamUpload {
    fn split(stream: RequestStream, trace: Trace) -> (Self, RecvStream) {
        let stream_id = stream.id().into_inner();
        let (stream, receive) = stream.split();
        (
            Self {
                stream,
                stream_id,
                trace,
                finished: false,
            },
            receive,
        )
    }

    async fn finish(mut self) -> io::Result<()> {
        self.stream.finish().await.map_err(stream_error)?;
        self.finished = true;
        self.trace.event("upload-fin", "upload", self.stream_id, "");
        Ok(())
    }
}

impl Drop for StreamUpload {
    fn drop(&mut self) {
        if !self.finished {
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

struct PacketUpload {
    template: Arc<PacketRequestTemplate>,
    id: String,
    next: u64,
    writer: Option<H3PacketWriter>,
    first_slot: Option<H3PacketWriter>,
    owner: Option<StreamReservation>,
    redial: PacketDial,
    sender: Sender,
    max_payload_bytes: usize,
    budget: NativeXhttpHeaderLimits,
    first_packet: Option<Box<NativePacketLayout>>,
    pacing: Arc<PostPacing>,
    trace: Trace,
}

#[derive(Clone)]
struct PacketDial {
    carrier: Arc<Client>,
    registry: Weak<ClientRegistry>,
    platform: crate::PlatformNetwork,
    remote: std::net::SocketAddr,
    detour_domain: Option<weneed_routing_core::DomainName>,
    source: Option<std::net::IpAddr>,
    candidates: Vec<DialCandidate>,
    scope: Option<crate::ResolverScope>,
    cancel: crate::CancellationToken,
}

impl PacketDial {
    async fn reserve(&self, deadline: Instant) -> io::Result<StreamReservation> {
        let dial = Dial {
            platform: &self.platform,
            remote: self.remote,
            detour_domain: self.detour_domain.clone(),
            source: self.source,
            scope: self.scope,
            deadline: deadline.into_std(),
            cancel: &self.cancel,
        };
        let registry = self.registry.upgrade().ok_or(io::ErrorKind::Interrupted)?;
        self.carrier
            .reserve_h3_continuation_ordered(&registry, &dial, &self.candidates)
            .await
            .map_err(io::Error::other)
    }
}

impl PacketUpload {
    fn prepare(&mut self, data: &[u8]) -> io::Result<(usize, PreparedRequest)> {
        if self.next == u64::MAX {
            return Err(io::Error::other(weneed_transport_core::PacketSendError::SequenceExhausted));
        }
        let layout = match self.first_packet.take() {
            Some(layout) => *layout,
            None => self.template.freeze_native_layout(
                &self.id, self.next, data.len(), &mut SystemPacketRequestRandom::new(),
            ).map_err(io::Error::other)?,
        };
        fit_packet(&layout, data, self.budget, &self.sender)
    }

    async fn send(
        &mut self,
        prepared: PreparedRequest,
        mut flight: PacketFlight,
        flights: Arc<PacketFlights>,
    ) -> io::Result<()> {
        let pacing = Arc::clone(&self.pacing);
        let start = pacing.ready().await?;
        let write_deadline = Instant::now() + prepared.write_timeout;
        let total_deadline = write_deadline + prepared.response_timeout;
        let mut attempt = self.next_attempt(write_deadline).await?;
        let (submitted, retried) = match attempt.submit(&prepared, self.budget, write_deadline, total_deadline, start, Some(&mut flight)).await {
            Ok(submitted) => (submitted, false),
            Err(error) if error.excluded && self.writer.is_some() => {
                drop(attempt);
                let start = pacing.ready_before(write_deadline).await?;
                attempt = self.rotate(write_deadline).await?;
                let submitted = attempt.submit(&prepared, self.budget, write_deadline, total_deadline, start, Some(&mut flight))
                    .await
                    .map_err(|error| error.io)?;
                (submitted, true)
            }
            Err(error) => return Err(error.io),
        };
        let registry = self.redial.registry.upgrade().ok_or(io::ErrorKind::Interrupted)?;
        let completion = PacketCompletion {
            pacing,
            redial: self.redial.clone(),
            prepared,
            budget: self.budget,
            write_deadline,
            total_deadline,
            retried,
        };
        registry.spawn_h3_post(async move {
            let _flight = flight;
            let result = tokio::select! {
                biased;
                () = flights.cancellation().cancelled() => return,
                result = completion.finish(attempt, submitted) => result,
            };
            if let Err(error) = result {
                flights.fail(error);
            }
        })?;
        self.next += 1;
        Ok(())
    }

    async fn next_attempt(&mut self, deadline: Instant) -> io::Result<PacketAttempt> {
        let mut slot = self.first_slot.take().or_else(|| {
            self.writer.as_ref().map(H3PacketWriter::packet_request)
        });
        if let Some(packet) = &mut slot {
            let ready = self.sender.first_rejected_request().is_none()
                && tokio::time::timeout_at(deadline, packet.reserve())
                    .await.map_err(|_| io::ErrorKind::TimedOut)??;
            if !ready {
                drop(slot);
                return self.rotate(deadline).await;
            }
        }
        Ok(PacketAttempt { sender: self.sender.clone(), slot, trace: self.trace })
    }

    async fn rotate(&mut self, deadline: Instant) -> io::Result<PacketAttempt> {
        self.writer = None;
        self.owner = None;
        let mut parent = self.redial.reserve(deadline).await?;
        self.sender = parent.h3_sender().map_err(io::Error::other)?;
        self.trace = self.trace.on_connection(&parent);
        let mut slot = parent.take_h3_packet_writer();
        self.writer = slot.as_mut().map(H3PacketWriter::split_writer);
        self.owner = Some(parent.opened());
        Ok(PacketAttempt { sender: self.sender.clone(), slot, trace: self.trace })
    }
}

struct PacketAttempt {
    sender: Sender,
    slot: Option<H3PacketWriter>,
    trace: Trace,
}

struct SubmittedPost {
    recv: RecvStream,
    id: u64,
    deadline: Instant,
}

impl PacketAttempt {
    fn classify(&self, id: u64, io: io::Error) -> PacketFailure {
        PacketFailure {
            io,
            excluded: self.sender.first_rejected_request().is_some_and(|boundary| id >= boundary),
        }
    }

    async fn submit(
        &mut self,
        prepared: &PreparedRequest,
        budget: NativeXhttpHeaderLimits,
        write_deadline: Instant,
        total_deadline: Instant,
        start: PostStart<'_>,
        flight: Option<&mut PacketFlight>,
    ) -> Result<SubmittedPost, PacketFailure> {
        if !request_fits_header_budget(&prepared.request, budget, self.sender.peer_max_field_section_size()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "XHTTP/H3 request exceeds a current header limit").into());
        }
        if let Some(writer) = &mut self.slot {
            writer.submit();
        }
        let result = tokio::time::timeout_at(
            write_deadline,
            async {
                if let Some(flight) = flight { flight.handoff(); }
                self.sender.send_request(prepared.request.clone()).await
            },
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        let stream = result.map_err(|error| {
            let excluded =
                error.is_remote_closing() && self.sender.first_rejected_request().is_some();
            PacketFailure {
                io: stream_error(error),
                excluded,
            }
        })?;
        let id = stream.id().into_inner();
        start.submitted();
        self.trace
            .event("request", "packet", id, prepared.request.method().as_str());
        let proof = |error| self.classify(id, error);
        let (mut upload, recv) = StreamUpload::split(stream, self.trace);
        tokio::time::timeout_at(write_deadline, async {
            if let Some(body) = prepared.body.as_ref().filter(|body| !body.is_empty()) {
                upload
                    .stream
                    .send_data(Bytes::from_owner(Arc::clone(body)))
                    .await
                    .map_err(stream_error)?;
            }
            upload.stream.finish().await.map_err(stream_error)?;
            upload.finished = true;
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(|_| proof(io::ErrorKind::TimedOut.into()))?
        .map_err(proof)?;
        Ok(SubmittedPost { recv, id, deadline: total_deadline.min(Instant::now() + prepared.response_timeout) })
    }

    async fn finish(&self, submitted: SubmittedPost) -> Result<(), PacketFailure> {
        let SubmittedPost { mut recv, id, deadline } = submitted;
        let response = tokio::time::timeout_at(deadline, recv.recv_response())
            .await
            .map_err(|_| self.classify(id, io::ErrorKind::TimedOut.into()))?
            .map_err(|error| self.classify(id, stream_error(error)))?;
        check_response(response.status(), self.trace, "packet", id)?;
        tokio::time::timeout_at(deadline, drain_upload_body(recv))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(())
    }
}

struct PacketCompletion {
    pacing: Arc<PostPacing>,
    redial: PacketDial,
    prepared: PreparedRequest,
    budget: NativeXhttpHeaderLimits,
    write_deadline: Instant,
    total_deadline: Instant,
    retried: bool,
}

impl PacketCompletion {
    async fn finish(self, attempt: PacketAttempt, submitted: SubmittedPost) -> io::Result<()> {
        let trace = attempt.trace;
        match attempt.finish(submitted).await {
            Ok(()) => return Ok(()),
            Err(error) if error.excluded && !self.retried && attempt.slot.is_some() => drop(attempt),
            Err(error) => return Err(error.io),
        }
        let start = self.pacing.ready_before(self.write_deadline).await?;
        let mut parent = self.redial.reserve(self.write_deadline).await?;
        let mut attempt = PacketAttempt {
            sender: parent.h3_sender().map_err(io::Error::other)?,
            slot: parent.take_h3_packet_writer(),
            trace: trace.on_connection(&parent),
        };
        let _parent = parent.opened();
        let submitted = attempt.submit(
            &self.prepared, self.budget, self.write_deadline, self.total_deadline, start, None,
        ).await.map_err(|error| error.io)?;
        attempt.finish(submitted).await.map_err(|error| error.io)
    }
}

fn fit_packet(
    layout: &NativePacketLayout,
    data: &[u8],
    budget: NativeXhttpHeaderLimits,
    sender: &Sender,
) -> io::Result<(usize, PreparedRequest)> {
    let peer = sender.peer_max_field_section_size();
    layout.fit(data, |length, parts| {
        let request = prepare_native_packet(parts, Version::HTTP_3, length)
            .map_err(|_| io::Error::other("invalid XHTTP/H3 packet request"))?;
        Ok(request_fits_header_budget(&request.request, budget, peer).then_some(request))
    })
}

struct PacketFailure {
    io: io::Error,
    excluded: bool,
}

impl From<io::Error> for PacketFailure {
    fn from(io: io::Error) -> Self {
        Self {
            io,
            excluded: false,
        }
    }
}

enum Upload {
    Stream(Box<StreamUpload>),
    Packets(Box<PacketUpload>),
}

impl Upload {
    fn queue(
        self,
        data: &[u8],
        flight: Option<(PacketFlight, Arc<PacketFlights>)>,
    ) -> io::Result<(usize, Operation<Option<Self>>)> {
        match self {
            Self::Stream(mut upload) => {
                let count = data.len().min(32 * 1024);
                let slice = data.get(..count).unwrap_or(data);
                let body = Bytes::copy_from_slice(slice);
                Ok((count, Box::pin(async move {
                    upload.stream.send_data(body).await.map_err(stream_error)?;
                    Ok(Some(Self::Stream(upload)))
                })))
            }
            Self::Packets(mut upload) => {
                let Some((flight, flights)) = flight else {
                    return Err(io::Error::other(
                        "missing XHTTP/H3 packet flight reservation",
                    ));
                };
                let maximum = data.len().min(upload.max_payload_bytes);
                let slice = data.get(..maximum).unwrap_or(data);
                let (count, request) = upload.prepare(slice)?;
                Ok((count, Box::pin(async move {
                    let cancellation = flights.cancellation().clone();
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                        result = upload.send(request, flight, flights) => result?,
                    }
                    Ok(Some(Self::Packets(upload)))
                })))
            }
        }
    }

    async fn finish(self) -> io::Result<Option<Self>> {
        if let Self::Stream(upload) = self {
            (*upload).finish().await?;
        }
        Ok(None)
    }
}

enum ReadState {
    External(XhttpDownloadStream),
    Headers(Operation<RecvStream>),
    Body(RecvStream),
    Failed(io::ErrorKind, Option<StatusCode>),
    End,
}

struct Reader {
    response: ReadState,
    buffered: Bytes,
}

impl Reader {
    fn new(response: ReadState) -> Self {
        Self {
            response,
            buffered: Bytes::new(),
        }
    }

    fn h3(mut recv: RecvStream, trace: Trace, role: &'static str) -> Self {
        Self::new(ReadState::Headers(Box::pin(async move {
            receive_head(&mut recv, trace, role).await?;
            Ok(recv)
        })))
    }
}

pub struct DownloadIo {
    reader: Reader,
    parent: StreamReservation,
}

impl DownloadIo {
    pub(crate) fn observe_parent(&self, facts: &crate::vless_raw_state::RawSessionFacts) {
        self.parent.observe_h3_parent(facts);
    }
}

impl AsyncRead for DownloadIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.reader).poll_read(cx, output);
        result.map_err(|error| self.parent.response_failure(error))
    }
}

enum WriteState {
    Ready(Upload),
    Busy(Operation<Option<Upload>>),
    Failed(Arc<io::Error>),
    Closed,
}

enum PostResponse {
    Inactive,
    Pending(Operation<()>, Arc<PostWaiters>),
    Failed(Arc<io::Error>),
}

// Tokio can poll the two halves with different wakers. The POST receive
// stream has one waker slot, so relay its notifications to both halves.
#[derive(Default)]
struct PostWaiters(Mutex<[Option<Waker>; 2]>);

impl PostWaiters {
    fn register(&self, direction: Direction, waker: &Waker) {
        let mut waiters = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = waiters.get_mut(direction as usize) {
            *slot = Some(waker.clone());
        }
    }
}

impl Wake for PostWaiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

pub struct ClientIo {
    pub(crate) session: crate::vless_raw_io::XhttpSessionMetadata,
    download: Reader,
    download_finished: bool,
    response_close: FinalResponse,
    upload: WriteState,
    post: PostResponse,
    flights: Option<Arc<PacketFlights>>,
    // Release the logical reservation after both HTTP directions are dropped.
    primary: Option<StreamReservation>,
    download_parent: Option<StreamReservation>,
}

impl ClientIo {
    pub(crate) fn observe_parents(&self, facts: &crate::vless_raw_state::RawSessionFacts) {
        if let Some(parent) = &self.primary {
            parent.observe_h3_parent(facts);
        } else if let WriteState::Ready(Upload::Packets(packet)) = &self.upload
            && let Some(owner) = &packet.owner
        {
            owner.observe_h3_parent(facts);
        }
        if let Some(download) = &self.download_parent {
            download.observe_h3_parent(facts);
        }
    }

    fn withdraw_download(&mut self) {
        // Release a dedicated GET slot only after dropping its actual stream.
        self.download = Reader::new(ReadState::End);
        self.download_finished = true;
        drop(self.download_parent.take());
    }

    fn fail_upload(&mut self, error: io::Error) -> io::Error {
        let error = Arc::new(error);
        self.upload = WriteState::Failed(Arc::clone(&error));
        if let PostResponse::Pending(_, waiters) = &self.post {
            waiters.wake_by_ref();
        }
        io::Error::new(error.kind(), error)
    }

    fn poll_upload(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let WriteState::Busy(operation) = &mut self.upload {
            self.upload = match ready!(operation.as_mut().poll(cx)) {
                Ok(Some(upload)) => WriteState::Ready(upload),
                Ok(None) => WriteState::Closed,
                Err(error) => return Poll::Ready(Err(self.fail_upload(error))),
            };
        }
        Poll::Ready(Ok(()))
    }

    fn poll_post(&mut self, cx: &mut Context<'_>, half: Half) -> Poll<io::Result<()>> {
        // A failed write is not a submitted FIN. Keep independent GET data
        // readable, but never report a clean EOF or wait for a POST deadline.
        if let WriteState::Failed(error) = &self.upload
            && (half == Half::Upload || self.download_finished)
        {
            return Poll::Ready(Err(io::Error::new(error.kind(), Arc::clone(error))));
        }
        let done = self.download_finished;
        #[cfg(feature = "udp-relay")]
        let done = done || self.response_close.withdrawing();
        let both_done = done && matches!(self.upload, WriteState::Closed);
        let result = match &mut self.post {
            PostResponse::Inactive => return Poll::Ready(Ok(())),
            PostResponse::Failed(error) => {
                return Poll::Ready(Err(io::Error::new(error.kind(), Arc::clone(error))));
            }
            PostResponse::Pending(operation, waiters) => {
                if both_done && self.response_close.waiting_on_other(half) {
                    return Poll::Ready(Ok(()));
                }
                let mut poll = |cx: &mut Context<'_>| {
                    let side = match half {
                        Half::Upload => Direction::Write,
                        Half::Download => Direction::Read,
                    };
                    waiters.register(side, cx.waker());
                    let waker = Waker::from(Arc::clone(waiters));
                    operation.as_mut().poll(&mut Context::from_waker(&waker))
                };
                let result = if both_done {
                    ready!(self.response_close.poll(cx, half, poll))
                } else {
                    match poll(cx) {
                        Poll::Pending => return Poll::Ready(Ok(())),
                        Poll::Ready(value) => value,
                    }
                };
                waiters.wake_by_ref();
                result
            }
        };
        self.post = PostResponse::Inactive;
        if let Err(error) = result {
            let error = match &self.primary {
                Some(parent) => parent.response_failure(error),
                None => error,
            };
            let error = Arc::new(error);
            self.post = PostResponse::Failed(Arc::clone(&error));
            // The GET receive half and the POST send half are session-local.
            // Dropping them stops the requests without closing their parent.
            self.withdraw_download();
            self.upload = WriteState::Failed(Arc::clone(&error));
            return Poll::Ready(Err(io::Error::new(error.kind(), error)));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for ClientIo {
    fn drop(&mut self) {
        if let Some(flights) = &self.flights {
            flights.cancellation().cancel();
        }
    }
}

impl AsyncRead for ClientIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        #[cfg(feature = "udp-relay")]
        if let Some(signal) = this.session.split_datagram() {
            if signal.is_cancelled() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            let result = this.poll_download(cx, output);
            this.response_close.observe_reader(cx, result.is_pending());
            return result;
        }
        this.poll_download(cx, output)
    }
}

impl ClientIo {
    fn poll_download(&mut self, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Some(flights) = &self.flights {
            flights.observe(Direction::Read, cx)?;
        }
        ready!(self.poll_post(cx, Half::Download))?;
        if self.download_finished {
            return Poll::Ready(Ok(()));
        }
        let before = output.remaining();
        if let Err(error) = ready!(Pin::new(&mut self.download).poll_read(cx, output)) {
            // External downloads classify against their own physical leg.
            let source = match self.download.response {
                ReadState::External(_) => None,
                _ => self.download_parent.as_ref().or(self.primary.as_ref()),
            };
            return Poll::Ready(Err(match source {
                Some(parent) => parent.response_failure(error),
                None => error,
            }));
        }
        if output.remaining() == before {
            self.download_finished = true;
            return self.poll_post(cx, Half::Download);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            match &mut self.response {
                ReadState::External(reader) => {
                    return Pin::new(reader.as_mut()).poll_read(cx, output);
                }
                ReadState::Headers(head) => {
                    match ready!(head.as_mut().poll(cx)) {
                        Ok(stream) => self.response = ReadState::Body(stream),
                        Err(error) => {
                            let status = error.get_ref()
                                .and_then(|cause| cause.downcast_ref::<ResponseStatus>())
                                .map(|status| status.0);
                            self.response = ReadState::Failed(error.kind(), status);
                            return Poll::Ready(Err(error));
                        }
                    }
                }
                ReadState::Body(stream) => match ready!(stream.poll_recv_data(cx)) {
                    Ok(Some(mut bytes)) => {
                        self.buffered = bytes.copy_to_bytes(bytes.remaining());
                    }
                    Ok(None) => {
                        self.response = ReadState::End;
                        return Poll::Ready(Ok(()));
                    }
                    Err(error) => {
                        let error = stream_error(error);
                        self.response = ReadState::Failed(error.kind(), None);
                        return Poll::Ready(Err(error));
                    }
                },
                ReadState::Failed(kind, status) => {
                    let error = status.map_or_else(
                        || io::Error::from(*kind),
                        |code| io::Error::new(*kind, ResponseStatus(code)),
                    );
                    return Poll::Ready(Err(error));
                }
                ReadState::End => return Poll::Ready(Ok(())),
            }
        }
        let count = output.remaining().min(self.buffered.len());
        output.put_slice(&self.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ClientIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        let flight = match &self.flights {
            Some(flights) => Some((ready!(flights.reserve(cx))?, Arc::clone(flights))),
            None => None,
        };
        let WriteState::Ready(upload) = std::mem::replace(&mut self.upload, WriteState::Closed)
        else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let (count, pending) = upload.queue(data, flight).map_err(|error| {
            let error = if let Some(flights) = &self.flights { flights.fail(error) } else { error };
            self.fail_upload(error)
        })?;
        self.upload = WriteState::Busy(pending);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A POST response must never hold up the open upload. A server may
        // send its final status only after receiving the request FIN.
        ready!(self.poll_post(cx, Half::Upload))?;
        if let Some(flights) = &self.flights {
            flights.observe(Direction::Write, cx)?;
        }
        let result = ready!(self.poll_upload(cx));
        if let Some(flights) = &self.flights {
            result.map_err(|error| flights.fail(error))?;
            return Poll::Ready(flights.observe(Direction::Write, cx));
        }
        Poll::Ready(result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        #[cfg(feature = "udp-relay")]
        this.response_close.take_upload(&this.session);
        let result = this.poll_request_end(cx);
        #[cfg(feature = "udp-relay")]
        if !this.download_finished && this.response_close.release_get(cx, result.is_ready()) {
            this.withdraw_download();
        }
        result
    }
}

impl ClientIo {
    fn poll_request_end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut *self).poll_flush(cx))?;
        if let Some(flights) = &self.flights {
            ready!(flights.drained(cx))?;
        }
        if let WriteState::Ready(upload) = std::mem::replace(&mut self.upload, WriteState::Closed) {
            self.upload = WriteState::Busy(Box::pin(upload.finish()));
            ready!(self.poll_upload(cx))?;
        }
        self.poll_post(cx, Half::Upload)
    }
}

#[cfg(test)]
#[path = "unit_tests/xhttp_h3_early_response_tests.rs"]
mod early_response_tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_h3_request_end_tests.rs"]
mod request_end_tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_h3_post_reply.rs"]
mod post_reply_tests;

#[cfg(test)]
#[path = "unit_tests/native_xhttp_h3_pool_tests.rs"]
mod pool_tests;
