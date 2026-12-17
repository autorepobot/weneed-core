// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Select one wire protocol for an already validated outbound. All
//! commands share the same opening and publication sequence.

use super::carrier::{Opening, Purpose};
use super::exchange::{Exchange, StreamRequest};
use super::types::{RawEndpoint, RawProtocolRuntime};
use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use crate::vless_raw_io::OwnedRawIo;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
    record_protocol_failure,
};
use std::sync::Arc;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

impl Exchange<'_> {
    async fn validate(
        &self,
        io: OwnedRawIo,
        opening: Opening,
        request: StreamRequest<'_>,
    ) -> Result<VlessRawUploadReady, VlessRawFailure> {
        #[cfg(feature = "transport-ws")]
        let maintenance = opening.maintenance();
        let negotiation = async {
            match &self.endpoint.protocol {
                RawProtocolRuntime::Vless(runtime) => {
                    self.negotiate_vless(io, runtime, request.into(), self.endpoint.body)
                        .await
                }
                RawProtocolRuntime::Trojan(plan) => self.negotiate_trojan(io, plan, request).await,
                RawProtocolRuntime::Vmess(plan) => self.negotiate_vmess(io, plan, request).await,
                RawProtocolRuntime::Shadowsocks(_) => Err(self.failed(Kind::Internal)),
            }
        };
        let (reader, writer) = opening.complete(negotiation).await?;
        Ok(VlessRawUploadReady {
            reader,
            writer,
            #[cfg(feature = "transport-ws")]
            maintenance,
        })
    }
}

impl RawEndpoint {
    /// Returns the wire protocol label owned by this endpoint (`"vless"`, `"trojan"`,
    /// `"vmess"`, or `"shadowsocks"`).
    #[must_use]
    pub const fn protocol_label(&self) -> &'static str {
        self.protocol.label()
    }

    pub(super) fn record_failure(
        &self,
        facts: &RawSessionFacts,
        failure: VlessRawFailure,
    ) -> VlessRawFailure {
        record_protocol_failure(facts, failure, self.protocol_label())
    }

    /// Opens an outbound TCP stream session using the default resolver scope.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing, security authentication, or request header submission fails.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn begin(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        self.begin_scoped(target, deadline, cancel, facts, None)
            .await
    }

    /// Opens an outbound TCP stream session using an optional resolver scope.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if TCP relay is disabled, dialing fails, security authentication fails, or request header submission fails.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        // The error context outlives protocol setup, including a failure before dialing.
        let attempt = async {
            if !self.allows_tcp_relay() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
            }
            if let Some(pool) = &self.mux_pool {
                return Box::pin(pool.open_tcp(target, deadline, cancel, expected_scope)).await;
            }
            let exchange = Exchange::new(self, deadline, cancel, Arc::clone(&facts), self.body);
            let (io, opening) = self
                .open_carrier(Purpose::Relay, deadline, cancel, &facts, expected_scope)
                .await?;
            if let Some(client) = self.shadowsocks_native() {
                return exchange
                    .shadowsocks_stream(io, opening, client, target)
                    .await;
            }
            let ready = exchange
                .validate(io, opening, StreamRequest::Forward(target))
                .await?;
            Ok(RawUploadReady::Vless(ready))
        };
        let ready = Box::pin(attempt)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))?;
        #[cfg(feature = "transport-xhttp")]
        let ready = self.bind_xhttp_response_deadline(ready, deadline);
        Ok(ready)
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn uses_xhttp(&self) -> bool {
        matches!(&self.transport, super::transport::Transport::Xhttp(_))
    }

    #[cfg(feature = "transport-xhttp")]
    fn bind_xhttp_response_deadline(
        &self,
        mut session: RawUploadReady,
        deadline: Instant,
    ) -> RawUploadReady {
        if self.uses_xhttp()
            && let RawUploadReady::Vless(ready) = &mut session
        {
            ready.reader.set_response_deadline(deadline);
        }
        session
    }

    /// Opens a pooled carrier stream for outbound `sing-mux` or `Mux.Cool` multiplexing.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if establishing the carrier, negotiating encryption, or sending the mux header fails.
    pub async fn open_mux_carrier(
        &self,
        mux_tcp_dest: Option<weneed_vless_wire::Destination>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<
        (
            VlessRawUploadReady,
            Option<weneed_stream_transport::sing_mux::BrutalTcpHandle>,
        ),
        VlessRawFailure,
    > {
        let attempt = async {
            let exchange = Exchange::new(self, deadline, cancel, Arc::clone(&facts), self.body);
            let (mut io, opening) = self
                .open_carrier(Purpose::Multiplex, deadline, cancel, &facts, expected_scope)
                .await?;
            let brutal_tcp = io.take_brutal_tcp();
            let ready = exchange
                .validate(io, opening, StreamRequest::Multiplex(mux_tcp_dest))
                .await?;
            Ok((ready, brutal_tcp))
        };
        Box::pin(attempt)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }

    /// Opens a VLESS `Command::Reverse` bridge carrier stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing, security or encryption handshakes, or reverse request submission fails.
    pub async fn begin_reverse(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> Result<VlessRawUploadReady, VlessRawFailure> {
        let attempt = async {
            if !matches!(&self.protocol, RawProtocolRuntime::Vless(_)) {
                return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
            }
            let exchange = Exchange::new(self, deadline, cancel, Arc::clone(&facts), self.body);
            let (io, opening) = self
                .open_carrier(Purpose::Relay, deadline, cancel, &facts, None)
                .await?;
            exchange.validate(io, opening, StreamRequest::Reverse).await
        };
        Box::pin(attempt)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }
}
