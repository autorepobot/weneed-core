// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::RawTlsClientPlan;

use crate::hooks::{
    DOQ_PROTOCOL_ERROR, DnsQuicPreparedEndpoint, DnsQuicRegistry, DnsQuicStreamReservation,
    dns_quic_backend,
};

use super::quic as dns_quic;
use super::*;

const QUIC_DNS_MAX: usize = 65_535;
const DNS_HEADER_BYTES: usize = 12;
const FIN_GRACE: Duration = Duration::from_secs(2);
const DOQ_REQUEST_CANCELLED: u32 = 3;

pub(super) struct Prepared {
    transport: Arc<dyn DnsQuicPreparedEndpoint>,
    padding: bool,
    authenticated: bool,
}

impl Prepared {
    pub(super) fn tls_identity(&self) -> [u8; 32] {
        self.transport.identity()
    }

    pub(super) fn new_with_quic_limits(
        tls: &RawTlsClientPlan,
        padding: bool,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        limits: weneed_config_adapter::GeneralQuicLimits,
    ) -> Result<Self, crate::RawTlsConfigError> {
        let backend = dns_quic_backend().ok_or(crate::RawTlsConfigError::TlsConfiguration)?;
        Ok(Self {
            transport: backend.prepare_doq(tls, quic, limits)?,
            padding,
            authenticated: !tls.insecure(),
        })
    }

    pub(super) fn client(&self, registry: Arc<dyn DnsQuicRegistry>) -> Client {
        Client {
            transport: dns_quic::Client::new(&self.transport, registry),
            padding: self.padding,
            authenticated: self.authenticated,
        }
    }
}

pub(in crate::config_driven_dns) struct Client {
    transport: dns_quic::Client,
    padding: bool,
    authenticated: bool,
}

impl Client {
    #[cfg(test)]
    pub(in crate::config_driven_dns) fn for_test(
        transport: Arc<dyn crate::hooks::DnsQuicClient>,
        registry: Arc<dyn DnsQuicRegistry>,
    ) -> Self {
        Self {
            transport: dns_quic::Client::from_parts(transport, registry),
            padding: false,
            authenticated: true,
        }
    }

    pub(in crate::config_driven_dns) const fn uses_authenticated_tls(&self) -> bool {
        self.authenticated
    }
    pub(in crate::config_driven_dns) async fn query(
        &self,
        query: &DnsQuery,
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let wire = if self.padding {
            query.with_padding()
        } else {
            query.clone()
        };
        let domain = wire.domain.clone();
        self.transport
            .exchange(&domain, endpoint, io, move |stream| {
                Box::pin(async move { exchange(stream, &wire).await })
            })
            .await
    }
}

struct QueryStreams {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    cancel: Option<u32>,
}

impl Drop for QueryStreams {
    fn drop(&mut self) {
        if let Some(code) = self.cancel {
            let _ = self.send.reset(code.into());
            let _ = self.recv.stop(code.into());
        }
    }
}

async fn exchange(
    mut stream: Box<dyn DnsQuicStreamReservation>,
    query: &DnsQuery,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let (send, recv) = stream
        .connection()
        .open_bi()
        .await
        .map_err(|_| LookupFailure::Network)?;
    stream.mark_opened();
    let conn = stream.connection();
    let mut io = QueryStreams {
        send,
        recv,
        cancel: Some(DOQ_REQUEST_CANCELLED),
    };
    let length = u16::try_from(query.bytes.len()).map_err(|_| LookupFailure::InvalidDomain)?;
    io.send
        .write_all(&length.to_be_bytes())
        .await
        .map_err(|_| LookupFailure::Network)?;
    io.send
        .write_all(&query.bytes)
        .await
        .map_err(|_| LookupFailure::Network)?;
    io.send.finish().map_err(|_| LookupFailure::Network)?;

    let mut length = [0_u8; 2];
    read_exact(conn, &mut io.recv, &mut length).await?;
    let length = usize::from(u16::from_be_bytes(length));
    if length < DNS_HEADER_BYTES {
        return Err(protocol_error(conn, b"short DNS response frame"));
    }
    let mut message = vec![0; length];
    read_exact(conn, &mut io.recv, &mut message).await?;
    if message.get(..2) != Some(&[0, 0]) {
        return Err(protocol_error(conn, b"nonzero DNS response ID"));
    }
    let response = parse_dns_response_with_edns(&message, query, QUIC_DNS_MAX, ResponseEdns::Doq);
    if matches!(response, Err(LookupFailure::DoqKeepalive)) {
        return Err(protocol_error(conn, b"forbidden EDNS TCP keepalive"));
    }

    let mut extra = [0];
    match tokio::time::timeout(FIN_GRACE, io.recv.read(&mut extra)).await {
        Ok(Ok(None)) => {
            io.cancel = None;
            stream.record_doq_fin(true);
        }
        Ok(Ok(Some(_))) => return Err(protocol_error(conn, b"bytes after DNS response frame")),
        Ok(Err(_)) => return Err(LookupFailure::Network),
        Err(_) => {
            io.cancel = Some(DOQ_PROTOCOL_ERROR);
            stream.record_doq_fin(false);
            return Err(LookupFailure::MalformedResponse);
        }
    }
    response.and_then(|response| {
        if response.truncated {
            Err(LookupFailure::MalformedResponse)
        } else {
            Ok(response)
        }
    })
}

async fn read_exact(
    conn: &quinn::Connection,
    recv: &mut quinn::RecvStream,
    buffer: &mut [u8],
) -> Result<(), LookupFailure> {
    match recv.read_exact(buffer).await {
        Ok(()) => Ok(()),
        Err(quinn::ReadExactError::FinishedEarly(_)) => Err(protocol_error(
            conn,
            b"FIN before the complete DNS response",
        )),
        Err(quinn::ReadExactError::ReadError(_)) => Err(LookupFailure::Network),
    }
}

fn protocol_error(conn: &quinn::Connection, reason: &[u8]) -> LookupFailure {
    conn.close(DOQ_PROTOCOL_ERROR.into(), reason);
    LookupFailure::MalformedResponse
}
