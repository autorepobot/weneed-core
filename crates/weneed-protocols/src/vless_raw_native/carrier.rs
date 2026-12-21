// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The only opening path for a stream, datagram tunnel or multiplexed
//! carrier. A protocol either commits admission with its first exchange or
//! hands it to a writer that cannot commit until application data arrives.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;

use super::tls_client::enforce_unencrypted_vision_tls13;
use super::types::RawEndpoint;
use crate::vless_raw_io::{EstablishmentAdmission, OwnedRawIo, RawIo};
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::{PlatformNetworkError, ResolverScope};

#[cfg(feature = "transport-ws")]
type Maintenance = crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>;

#[derive(Clone, Copy)]
pub(super) enum Purpose {
    Relay,
    Multiplex,
}

#[must_use]
pub(super) struct Opening {
    admission: EstablishmentAdmission,
    progress: Progress,
    facts: Arc<RawSessionFacts>,
}

pub(super) struct Progress {
    #[cfg(feature = "transport-ws")]
    maintenance: Option<Maintenance>,
}

impl Progress {
    /// Keep lazy stream setup moving without spawning a detached driver.
    pub(super) async fn drive<F: Future>(self, work: F) -> Result<F::Output, VlessRawFailure> {
        #[cfg(feature = "transport-ws")]
        if let Some(maintenance) = self.maintenance {
            tokio::pin!(work, maintenance);
            return tokio::select! {
                biased;
                result = &mut work => Ok(result),
                () = &mut maintenance => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
            };
        }
        Ok(work.await)
    }
}

impl Opening {
    #[cfg(feature = "transport-ws")]
    pub(super) fn maintenance(&self) -> Option<Maintenance> {
        self.progress.maintenance.clone()
    }

    pub(super) fn delegate(self) -> (EstablishmentAdmission, Progress) {
        (self.admission, self.progress)
    }

    pub(super) async fn complete<T>(
        self,
        work: impl Future<Output = Result<T, VlessRawFailure>>,
    ) -> Result<T, VlessRawFailure> {
        let ready = self
            .progress
            .drive(work)
            .await
            .map_err(|e| self.facts.fail(e))??;
        self.admission.commit().map_err(|error| {
            self.facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            ))
        })?;
        Ok(ready)
    }
}

impl RawEndpoint {
    pub(super) async fn open_carrier(
        &self,
        purpose: Purpose,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<ResolverScope>,
    ) -> Result<(OwnedRawIo, Opening), VlessRawFailure> {
        let io = self
            .dial_carrier(deadline, cancel, facts, expected_scope)
            .await?;
        enforce_unencrypted_vision_tls13(self.dial.security.kind(), self.body, facts)?;
        // Pools enforce their own stream admission. A direct stream instead
        // serializes establishment on its network lease.
        let serialize_io = self.transport.serialize_admission();
        let admission = EstablishmentAdmission::new(
            self.dial.platform.network_authority().clone(),
            expected_scope,
            io.network_lease().cloned(),
            serialize_io,
        );
        let brutal_tcp = match purpose {
            Purpose::Relay => None,
            Purpose::Multiplex => io.brutal_tcp_handle(),
        };
        #[cfg(feature = "transport-ws")]
        let (io, maintenance) =
            if let super::transport::Transport::WebSocket(options) = &self.transport {
                let ordinary_wss = io.wss_tls_capable();
                let outer_max_plaintext =
                    weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
                let mut lazy = crate::ws_transport::WsClientIo::new(
                    io,
                    options.as_ref().clone(),
                    deadline,
                    cancel.clone(),
                )
                .with_max_plaintext(outer_max_plaintext)
                .with_carrier_observer(RawIo::tls_closure_snapshot);
                if ordinary_wss {
                    lazy = lazy.with_wss_protocol_close(RawIo::poll_wss_close_notify);
                }
                let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(lazy);
                (RawIo::Ws(Box::new(shared)), Some(maintenance))
            } else {
                (io, None)
            };
        let mut io = OwnedRawIo::new(io, Arc::clone(facts), &self.dial.counters)
            .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
            .with_establishment_admission(admission.clone());
        io.capture_brutal_tcp(brutal_tcp);
        Ok((
            io,
            Opening {
                admission,
                facts: Arc::clone(facts),
                progress: Progress {
                    #[cfg(feature = "transport-ws")]
                    maintenance,
                },
            },
        ))
    }

    async fn dial_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        #[cfg(feature = "transport-grpc")]
        if let super::transport::Transport::Grpc(pool) = &self.transport {
            use super::types::RawProtocolRuntime;

            // A separate response header is validated by the VLESS or VMess
            // decoder. Trojan and Shadowsocks go straight to their body codecs.
            let deadlines = match &self.protocol {
                RawProtocolRuntime::Trojan(_) | RawProtocolRuntime::Shadowsocks(_) => {
                    crate::GrpcDeadlineHandle::through_response_headers()
                }
                RawProtocolRuntime::Vless(_) | RawProtocolRuntime::Vmess(_) => {
                    crate::GrpcDeadlineHandle::default()
                }
            };
            if facts.grpc_deadlines.set(deadlines.clone()).is_err() {
                return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Internal)));
            }
            let stream = crate::grpc_client::GrpcClientIo::new_scoped(
                pool.as_ref().clone(),
                deadline,
                cancel.clone(),
                Arc::clone(facts),
                deadlines,
                expected_scope,
            );
            return Ok(RawIo::Grpc(Box::new(stream)));
        }
        self.connect_transport(deadline, cancel, facts, expected_scope)
            .await
            .map_err(|error| facts.fail(error))
    }
}
