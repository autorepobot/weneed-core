// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Trojan raw TCP/TLS endpoint. Trojan owns only its request header state;
//! physical DNS, TCP, TLS and `PathLease` handling remain shared.
use weneed_reality_server_flight::CancellationToken;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use weneed_config_adapter::{
    AddressPlan, OutboundHandlerPlan, OutboundProtocolPlan, SendThroughAddressPlan, StreamNetwork,
    StreamSecurityPlan,
};
use weneed_routing_core::{Destination, DomainName};
use zeroize::Zeroizing;

use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use crate::vless_raw_io::{self, OwnedRawIo, RawIo};
use crate::vless_raw_native::{PreparedTlsClient, VlessRawPrepareError};
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawBodyMode, VlessRawFailure,
    VlessRawFailureKind as Kind, VlessRawPhase as Phase, VlessRawSecurity,
    record_protocol_failure,
};
use crate::ws_resolution::ScopedServerResolver;
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, TcpDispatchError};

#[derive(Clone)]
enum TrojanPhysicalServer {
    Static(SocketAddr),
    Scoped(ScopedServerResolver),
}

#[derive(Clone)]
pub struct TrojanEndpoint {
    server: TrojanPhysicalServer,
    source: Option<IpAddr>,
    tls: PreparedTlsClient,
    authentication: Zeroizing<[u8; 56]>,
    platform: PlatformNetwork,
    counters: Arc<RawCounters>,
}

impl TrojanEndpoint {
    /// Prepares a raw TCP/TLS Trojan outbound endpoint from a validated outbound handler plan.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if the plan is not a supported raw TCP/TLS Trojan
    /// outbound, TLS client preparation fails, or platform coverage validation fails.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn weneed_routing_core::AddressSelector>,
    ) -> Result<Self, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        let OutboundProtocolPlan::Trojan(trojan) = outbound.protocol() else {
            return Err(unsupported("non-Trojan outbound"));
        };
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("Trojan mux"));
        }
        let stream = outbound
            .stream()
            .ok_or(unsupported("Trojan requires raw TCP with TLS"))?;
        if stream.network() != StreamNetwork::Tcp
            || stream.xhttp().is_some()
            || stream.address().is_some()
            || stream.port().is_some()
        {
            return Err(unsupported("Trojan requires raw TCP without overrides"));
        }
        let StreamSecurityPlan::Tls(tls) = stream.security() else {
            return Err(unsupported("Trojan requires ordinary TLS"));
        };
        let tls = tls
            .raw_client()
            .ok_or(unsupported("Trojan raw TLS client configuration required"))
            .and_then(PreparedTlsClient::prepare)?;

        let server = match trojan.address() {
            AddressPlan::Ip(address) => {
                TrojanPhysicalServer::Static(SocketAddr::new(*address, trojan.port()))
            }
            AddressPlan::Domain(domain) => {
                let domain = DomainName::new(domain.clone()).map_err(|_| {
                    VlessRawPrepareError::Configuration("invalid Trojan physical server domain")
                })?;
                let backend = resolution_backend.ok_or(VlessRawPrepareError::Configuration(
                    "scoped physical resolver backend required",
                ))?;
                TrojanPhysicalServer::Scoped(ScopedServerResolver::new(
                    domain,
                    trojan.port(),
                    backend,
                    selector,
                    platform.network_authority().clone(),
                ))
            }
        };
        let source = match outbound.send_through() {
            None => None,
            Some(source) if source.prefix().is_some() => {
                return Err(unsupported("Trojan sendThrough prefix"));
            }
            Some(source) => match source.address() {
                SendThroughAddressPlan::Ip(address) => Some(*address),
                _ => return Err(unsupported("Trojan sendThrough must be an IP literal")),
            },
        };
        platform
            .validate_coverage(&[PlatformNetworkPurpose::TrojanRawTcp])
            .map_err(VlessRawPrepareError::Platform)?;
        Ok(Self {
            server,
            source,
            tls,
            authentication: Zeroizing::new(*trojan.authentication_hash()),
            platform,
            counters,
        })
    }

    #[must_use]
    pub fn authentication(&self) -> &[u8; 56] {
        &self.authentication
    }

    /// Connects to the Trojan server, commits admission, and returns the split upload-ready stream.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if connection, header encoding, or network admission fails.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let err_facts = Arc::clone(&facts);
        async move {
            let _attempt = LiveGuard::new(&self.counters.attempts);
            facts.update(|state| {
                state.security = Some(VlessRawSecurity::Tls);
                state.body_mode = Some(VlessRawBodyMode::Plain);
            });
            let io = self
                .connect(deadline, cancel, &facts, expected_scope)
                .await
                .map_err(|failure| facts.fail(failure))?;
            let admission = vless_raw_io::EstablishmentAdmission::new(
                self.platform.network_authority().clone(),
                expected_scope,
                io.network_lease().cloned(),
                true,
            );
            let io_admission = admission.clone();
            let io = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
                .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
                .with_establishment_admission(io_admission);
            let wire_target = crate::trojan_udp::wire_destination(target).map_err(|_| {
                facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::MalformedTrojan,
                ))
            })?;
            let authentication =
                crate::trojan_protocol::PasswordHash::from_wire_bytes_ref(self.authentication())
                    .map_err(|_| {
                        facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::MalformedTrojan,
                        ))
                    })?;
            let header = crate::trojan_protocol::FirstWrite::tcp_header_with_hash(
                &authentication,
                &wire_target,
            )
            .map_err(|_| {
                facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::MalformedTrojan,
                ))
            })?
            .into_bytes();
            admission.commit().map_err(|error| {
                facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                ))
            })?;
            let (reader, writer) =
                vless_raw_io::split_trojan(io, header, facts, Arc::clone(&self.counters));
            Ok(RawUploadReady::Vless(VlessRawUploadReady {
                reader,
                writer,
                #[cfg(feature = "transport-ws")]
                maintenance: None,
            }))
        }
        .await
        .map_err(|failure| record_protocol_failure(&err_facts, failure, "trojan"))
    }

    /// Resolves the Trojan server if needed and establishes the outer TLS-authenticated stream.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if cancelled, timed out, network admission fails, resolution
    /// fails, or TCP/TLS connection establishment fails.
    pub async fn connect(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        async {
            if cancel.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }
            let _ = self
                .platform
                .network_authority()
                .begin_candidate_scoped(expected_scope)
                .map_err(|error| {
                    VlessRawFailure::new(
                        Phase::Connect,
                        Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                    )
                })?;
            let (server, scope) = match &self.server {
                TrojanPhysicalServer::Static(server) => (*server, expected_scope),
                TrojanPhysicalServer::Scoped(resolver) => {
                    let resolution = resolver
                        .resolve_async_scoped(deadline, cancel, expected_scope)
                        .await
                        .map_err(|error| match error {
                            TcpDispatchError::Cancelled => {
                                VlessRawFailure::new(Phase::Connect, Kind::Cancelled)
                            }
                            TcpDispatchError::DeadlineExceeded => {
                                VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                            }
                            TcpDispatchError::Platform(error) => {
                                VlessRawFailure::new(Phase::Connect, Kind::Platform(error))
                            }
                            _ => VlessRawFailure::new(Phase::Connect, Kind::Internal),
                        })?;
                    (resolution.address(), Some(resolution.scope()))
                }
            };
            let (io, lease, reservation, _) = self
                .tls
                .connect_and_authenticate(
                    &self.platform,
                    PlatformNetworkPurpose::TrojanRawTcp,
                    server,
                    self.source,
                    scope,
                    crate::vless_raw_native::TlsHandshakeContext {
                        deadline,
                        cancel,
                        facts,
                        counters: &self.counters,
                    },
                )
                .await?;
            Ok(RawIo::with_tcp_socket(io, lease, reservation))
        }
        .await
        .map_err(|failure| failure.with_protocol_if_unset("trojan"))
    }
}
