// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shadowsocks owns the first-write admission. Its per-stream salt, replay
//! filter and deferred header must stay with the application writer.

use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::carrier::{Opening, Purpose};
use super::exchange::Exchange;
use super::types::{NativeShadowsocksOutboundState, RawEndpoint};
use crate::shadowsocks_outbound;
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_body::RawBodyKind;
use crate::vless_raw_io::OwnedRawIo;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

impl Exchange<'_> {
    pub(super) async fn shadowsocks_stream(
        &self,
        io: OwnedRawIo,
        opening: Opening,
        client: &NativeShadowsocksOutboundState,
        target: &Destination,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        #[cfg(feature = "transport-ws")]
        let maintenance = opening.maintenance();
        let (admission, progress) = opening.delegate();
        let establish = async {
            #[cfg(feature = "transport-httpupgrade")]
            let mut io = io;
            #[cfg(feature = "transport-httpupgrade")]
            self.upgrade(&mut io).await?;
            Ok(RawUploadReady::Shadowsocks(
                shadowsocks_outbound::ShadowsocksUploadReady::new(
                    io,
                    admission,
                    &client.plan,
                    target.clone(),
                    Arc::clone(&client.response_bloom),
                    self.endpoint.ntp_clock.clone(),
                    #[cfg(feature = "transport-ws")]
                    maintenance,
                ),
            ))
        };
        progress.drive(establish).await?
    }
}

impl RawEndpoint {
    /// Opens a native Shadowsocks multiplexed carrier stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the endpoint is not TCP-capable Shadowsocks or if carrier establishment fails.
    pub async fn open_shadowsocks_mux_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<
        (
            crate::shadowsocks_stream::ClientMuxBridge,
            Option<weneed_stream_transport::sing_mux::BrutalTcpHandle>,
        ),
        VlessRawFailure,
    > {
        self.establish_shadowsocks_mux(deadline, cancel, Arc::clone(&facts), expected_scope)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }

    async fn establish_shadowsocks_mux(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<
        (
            crate::shadowsocks_stream::ClientMuxBridge,
            Option<weneed_stream_transport::sing_mux::BrutalTcpHandle>,
        ),
        VlessRawFailure,
    > {
        let Some(ss) = self.shadowsocks_native() else {
            return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Internal)));
        };
        if !ss.plan.tcp_relay() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
        }
        let exchange = Exchange::new(self, deadline, cancel, facts, RawBodyKind::Plain);
        let (mut io, opening) = self
            .open_carrier(
                Purpose::Multiplex,
                deadline,
                cancel,
                &exchange.facts,
                expected_scope,
            )
            .await?;
        let (admission, progress) = opening.delegate();
        let brutal_tcp = io.take_brutal_tcp();
        let establish = async {
            #[cfg(feature = "transport-httpupgrade")]
            exchange.upgrade(&mut io).await?;
            shadowsocks_outbound::open_shadowsocks_mux_carrier(
                io,
                admission,
                &ss.plan,
                Arc::clone(&ss.response_bloom),
                self.ntp_clock.clone(),
                deadline,
                cancel,
            )
            .await
        };
        let duplex = progress.drive(establish).await??;
        Ok((duplex, brutal_tcp))
    }
}
