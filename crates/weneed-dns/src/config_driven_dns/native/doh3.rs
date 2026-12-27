// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::{Buf, Bytes};
use http::{Method, Version};
use weneed_config_adapter::NativeDnsHttpsPlan;
use weneed_h3_transport::{h3, h3_quinn};

use crate::configured_doh::{DohHttpResponse, DohResponseBody, build_request};
use crate::hooks::{
    DnsQuicPreparedEndpoint, DnsQuicRegistry, DnsQuicStreamReservation, dns_quic_backend,
};

use super::https::{PreparedHttp, parse_response};
use super::quic;
use super::*;

pub(super) struct Prepared {
    http: PreparedHttp,
    quic: Arc<dyn DnsQuicPreparedEndpoint>,
    authenticated: bool,
}

impl Prepared {
    pub(super) fn tls_identity(&self) -> [u8; 32] {
        self.quic.identity()
    }

    pub(super) fn new_with_quic_limits(
        plan: &NativeDnsHttpsPlan,
        resolver_index: usize,
        quic_plan: weneed_config_adapter::NativeQuicGeneralPlan,
        limits: weneed_config_adapter::GeneralQuicLimits,
        default_user_agent: &str,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        let http = PreparedHttp::new(&plan.http, resolver_index, false, default_user_agent)?;
        let backend = dns_quic_backend().ok_or(ConfigDrivenDnsCapabilityError::NativeTls {
            resolver_index,
            cause: crate::RawTlsConfigError::TlsConfiguration,
        })?;
        let quic = backend.prepare_doh3(&plan.tls, quic_plan, limits).map_err(|cause| {
            ConfigDrivenDnsCapabilityError::NativeTls {
                resolver_index,
                cause,
            }
        })?;
        Ok(Self {
            http,
            quic,
            authenticated: !plan.tls.insecure(),
        })
    }

    pub(super) fn client(&self, registry: Arc<dyn DnsQuicRegistry>) -> Client {
        Client {
            http: self.http.clone(),
            quic: quic::Client::new(&self.quic, registry),
            authenticated: self.authenticated,
        }
    }
}

pub(in crate::config_driven_dns) struct Client {
    http: PreparedHttp,
    quic: quic::Client,
    authenticated: bool,
}

impl Client {
    pub(in crate::config_driven_dns) const fn uses_authenticated_tls(&self) -> bool {
        self.authenticated
    }
    pub(in crate::config_driven_dns) async fn query(
        &self,
        query: &DnsQuery,
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let padded = self.http.padding.then(|| query.with_padding());
        let wire = padded.as_ref().unwrap_or(query);
        let request = build_request(
            &self.http.endpoint,
            &wire.bytes,
            Some(&self.http.request),
            Version::HTTP_3,
        )
        .map_err(map_doh_failure)?;
        let wire_bytes = wire.bytes.clone();
        let response = self
            .quic
            .exchange(&wire.domain, endpoint, io, move |reservation| {
                Box::pin(async move { query_stream(reservation, request, &wire_bytes).await })
            })
            .await?;
        parse_response(&response.body, response.age, wire, io.deadline)
    }
}

type Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct RequestStream {
    stream: Stream,
    complete: bool,
}

impl Drop for RequestStream {
    fn drop(&mut self) {
        if !self.complete {
            self.stream
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

async fn query_stream(
    mut reservation: Box<dyn DnsQuicStreamReservation>,
    request: http::Request<()>,
    wire: &[u8],
) -> Result<DohHttpResponse, LookupFailure> {
    let mut sender = reservation
        .h3_sender()
        .map_err(|_| LookupFailure::Network)?;
    let body_required = request.method() == Method::POST;
    let stream = sender
        .send_request(request)
        .await
        .map_err(|_| LookupFailure::Network)?;
    reservation.mark_opened();
    let _reservation = reservation;
    let mut request = RequestStream {
        stream,
        complete: false,
    };
    if body_required {
        request
            .stream
            .send_data(Bytes::copy_from_slice(wire))
            .await
            .map_err(|_| LookupFailure::Network)?;
        request.stream.finish().await.map_err(|_| LookupFailure::Network)?;
    } else {
        weneed_h3_transport::client::finish_bodyless_request(&mut request.stream)
            .await
            .map_err(|_| LookupFailure::Network)?;
    }
    let head = request
        .stream
        .recv_response()
        .await
        .map_err(|_| LookupFailure::Network)?;
    let mut output =
        DohResponseBody::new(head.status(), head.headers(), true).map_err(map_doh_failure)?;
    while let Some(mut bytes) = request
        .stream
        .recv_data()
        .await
        .map_err(|_| LookupFailure::Network)?
    {
        while bytes.has_remaining() {
            let chunk = bytes.chunk();
            output.append(chunk).map_err(map_doh_failure)?;
            bytes.advance(chunk.len());
        }
    }
    let output = output.finish().map_err(map_doh_failure)?;
    if request
        .stream
        .recv_trailers()
        .await
        .map_err(|_| LookupFailure::Network)?
        .is_some()
    {
        return Err(LookupFailure::MalformedResponse);
    }
    request.complete = true;
    Ok(output)
}
