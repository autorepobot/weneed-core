// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Protocol-specific datagram framing above the shared stream carrier.

use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "udp-relay")]
use weneed_config_adapter::VlessFlow;
use weneed_reality_server_flight::CancellationToken;

use super::carrier::Purpose;
use super::exchange::Exchange;
use super::helpers::VmessUdpIoReady;
use super::types::{RawEndpoint, RawProtocolRuntime};
#[cfg(feature = "udp-relay")]
use super::{helpers::VlessUdpIoReady, types::NativeTrojanUdpCarrierReady, vless};
#[cfg(feature = "udp-relay")]
use crate::socks_raw_async_session::VlessRawUploadReady;
use crate::vless_raw_body::RawBodyKind;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

impl RawEndpoint {
    /// Opens a native `VMess` UDP carrier session over the configured transport.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the endpoint is not UDP-capable `VMess` or if carrier establishment or request submission fails.
    pub async fn open_vmess_udp_io(
        &self,
        target: &weneed_vmess_wire::Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<VmessUdpIoReady, VlessRawFailure> {
        let facts = Arc::new(RawSessionFacts::new());
        let attempt = async {
            let RawProtocolRuntime::Vmess(client) = &self.protocol else {
                return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
            };
            if !client.udp_relay {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
            }
            let exchange = Exchange::new(
                self,
                deadline,
                cancel,
                Arc::clone(&facts),
                RawBodyKind::Plain,
            );
            let (mut io, opening) = self
                .open_carrier(Purpose::Relay, deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(feature = "transport-ws")]
            let maintenance = opening.maintenance();
            let (encoder, response) = opening
                .complete(exchange.vmess_header(
                    &mut io,
                    client,
                    weneed_vmess_wire::Command::Udp,
                    Some(target),
                ))
                .await?;
            Ok(VmessUdpIoReady {
                io,
                encoder,
                response,
                #[cfg(feature = "transport-ws")]
                maintenance,
            })
        };
        Box::pin(attempt)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }

    /// Opens a VLESS `Command::Udp` session across the unified raw transport stack.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing, encryption handshake, or request header submission fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_vless_udp_io(
        &self,
        target: &weneed_vless_wire::Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<VlessUdpIoReady, VlessRawFailure> {
        let facts = Arc::new(RawSessionFacts::new());
        let attempt = async {
            let RawProtocolRuntime::Vless(runtime) = &self.protocol else {
                return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
            };
            // Native datagrams use length framing instead of Vision records.
            let body = match self.body {
                RawBodyKind::Plain | RawBodyKind::Vision => RawBodyKind::Plain,
                RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted => RawBodyKind::Encrypted,
            };
            let exchange = Exchange::new(self, deadline, cancel, Arc::clone(&facts), body);
            let (io, opening) = self
                .open_carrier(Purpose::Relay, deadline, cancel, &facts, expected_scope)
                .await?;
            let lease = io.network_lease().cloned();
            #[cfg(feature = "transport-xhttp")]
            let io = io.with_datagram_shutdown();
            #[cfg(feature = "transport-mkcp")]
            let mkcp_peer_close = io.mkcp_peer_close();
            #[cfg(feature = "transport-ws")]
            let maintenance = opening.maintenance();
            let (reader, writer) = opening
                .complete(exchange.negotiate_vless(
                    io,
                    runtime,
                    vless::Command::Datagram(target.clone()),
                    body,
                ))
                .await?;
            Ok(VlessUdpIoReady {
                ready: VlessRawUploadReady {
                    reader,
                    writer,
                    #[cfg(feature = "transport-ws")]
                    maintenance,
                },
                lease,
                #[cfg(feature = "transport-mkcp")]
                mkcp_peer_close,
            })
        };
        Box::pin(attempt)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }

    /// Opens a native Trojan UDP carrier stream over the configured transport.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the endpoint is not UDP-capable Trojan or if carrier establishment fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_trojan_udp_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeTrojanUdpCarrierReady, VlessRawFailure> {
        let attempt = async {
            let RawProtocolRuntime::Trojan(plan) = &self.protocol else {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
            };
            if !plan.udp_relay || plan.flow == VlessFlow::Vision {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
            }
            let exchange = Exchange::new(
                self,
                deadline,
                cancel,
                Arc::clone(&facts),
                RawBodyKind::Plain,
            );
            let (mut io, opening) = self
                .open_carrier(Purpose::Relay, deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(feature = "transport-ws")]
            let maintenance = opening.maintenance();
            opening
                .complete(async {
                    #[cfg(feature = "transport-httpupgrade")]
                    exchange.upgrade(&mut io).await?;
                    exchange.wrap_trojan(&mut io, plan)
                })
                .await?;
            Ok(NativeTrojanUdpCarrierReady {
                #[cfg(feature = "transport-xhttp")]
                io: io.with_datagram_shutdown(),
                #[cfg(not(feature = "transport-xhttp"))]
                io,
                authentication: plan.password_sha224_hex,
                #[cfg(feature = "transport-ws")]
                maintenance,
            })
        };
        Box::pin(attempt)
            .await
            .map_err(|failure| self.record_failure(&facts, failure))
    }
}
