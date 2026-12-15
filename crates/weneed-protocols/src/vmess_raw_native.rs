// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native `VMess` AEAD over ordinary TCP with no outer stream security.
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::{
    AddressPlan, OutboundHandlerPlan, OutboundProtocolPlan, SendThroughAddressPlan, StreamNetwork,
    StreamSecurityPlan, VmessSecurity,
};
use weneed_routing_core::{AddressSelector, Destination, Host};
use weneed_vmess_wire::{
    Address, ClientSession, ClientSessionConfig, Command, Destination as WireDestination, Security,
    VmessAuthLengthMode,
};

use crate::raw_native::{connect_plain_tcp_platform_candidates, resolve_server_target};
use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use crate::vless_raw_io::{EstablishmentAdmission, OwnedRawIo, RawIo, split_vmess};
use crate::vless_raw_native::{PhysicalServer, send_header};
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, record_protocol_failure,
};
use crate::ws_resolution::ScopedServerResolver;
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VmessRawPrepareError {
    Unsupported(&'static str),
    Configuration(&'static str),
    Platform(PlatformNetworkError),
}

impl fmt::Display for VmessRawPrepareError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "raw VMess preparation: {self:?}")
    }
}

impl std::error::Error for VmessRawPrepareError {}

#[derive(Clone)]
pub struct VmessRawEndpoint {
    server: PhysicalServer,
    source: Option<IpAddr>,
    uuid: [u8; 16],
    security: Security,
    platform: PlatformNetwork,
    counters: Arc<RawCounters>,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
}

impl VmessRawEndpoint {
    /// Pure preparation: no session randomness, DNS, socket, or runtime owner.
    ///
    /// # Errors
    ///
    /// Returns [`VmessRawPrepareError`] if the outbound uses unsupported transport/security options,
    /// has an invalid physical server configuration, or fails platform coverage checks.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
    ) -> Result<Self, VmessRawPrepareError> {
        let unsupported = VmessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("VMess mux"));
        }
        let OutboundProtocolPlan::Vmess(vmess) = outbound.protocol() else {
            return Err(unsupported("non-VMess outbound"));
        };
        if let Some(stream) = outbound.stream() {
            if stream.network() != StreamNetwork::Tcp || stream.xhttp().is_some() {
                return Err(unsupported("VMess requires native TCP without XHTTP"));
            }
            if !matches!(stream.security(), StreamSecurityPlan::None) {
                return Err(unsupported("VMess requires stream security=none"));
            }
            if stream.address().is_some() || stream.port().is_some() {
                return Err(unsupported("VMess stream address/port override"));
            }
        }

        let startup = Arc::new(OnceLock::new());
        let server = match vmess.address() {
            AddressPlan::Ip(address @ IpAddr::V4(_)) => {
                startup
                    .set(SocketAddr::new(*address, vmess.port()))
                    .map_err(|_| {
                        VmessRawPrepareError::Configuration(
                            "VMess physical address slot already initialized",
                        )
                    })?;
                PhysicalServer::Startup(startup)
            }
            AddressPlan::Domain(domain) => {
                let domain = weneed_routing_core::DomainName::new(domain.clone()).map_err(|_| {
                    VmessRawPrepareError::Configuration("invalid VMess physical server domain")
                })?;
                let backend = resolution_backend.ok_or(VmessRawPrepareError::Configuration(
                    "scoped VMess physical resolver backend required",
                ))?;
                PhysicalServer::Scoped(ScopedServerResolver::new(
                    domain,
                    vmess.port(),
                    backend,
                    selector,
                    platform.network_authority().clone(),
                ))
            }
            AddressPlan::Ip(_) => {
                return Err(unsupported(
                    "VMess physical server must be IPv4 literal or domain",
                ));
            }
        };
        let source = match outbound.send_through() {
            None => None,
            Some(source) if source.prefix().is_some() => {
                return Err(unsupported("VMess sendThrough prefix"));
            }
            Some(source) => match source.address() {
                SendThroughAddressPlan::Ip(ip) if ip.is_ipv4() => Some(*ip),
                _ => return Err(unsupported("VMess sendThrough must be IPv4 literal")),
            },
        };
        platform
            .validate_coverage(&[PlatformNetworkPurpose::VmessRawTcp])
            .map_err(VmessRawPrepareError::Platform)?;
        let security = match vmess.user().security() {
            VmessSecurity::Auto => Security::Auto,
            VmessSecurity::Aes128Gcm => Security::Aes128Gcm,
            VmessSecurity::ChaCha20Poly1305 => Security::ChaCha20Poly1305,
        };
        Ok(Self {
            server,
            source,
            uuid: vmess.user().id(),
            security,
            platform,
            counters,
            ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
        })
    }

    pub fn set_ntp_clock(&mut self, clock: Option<Arc<crate::ntp_sync::NtpClock>>) {
        self.ntp_clock = clock;
    }

    fn build_client_session(
        &self,
        destination: &WireDestination,
    ) -> Result<ClientSession, weneed_vmess_wire::VmessError> {
        let resolved = self.security.resolve();
        let timestamp_unix_secs = self
            .ntp_clock
            .as_ref()
            .map(|clock| clock.now_unix_ms().div_euclid(1000));
        ClientSession::new_configured(
            self.uuid,
            ClientSessionConfig {
                security: resolved,
                command: Command::Tcp,
                global_padding: resolved.is_aead(),
                auth_len: VmessAuthLengthMode::Off,
                timestamp_unix_secs,
            },
            Some(destination),
        )
    }

    /// Connects and sends the authenticated `VMess` request header within the given deadline and scope.
    ///
    /// # Errors
    ///
    /// Returns a [`VlessRawFailure`] if target resolution, TCP connection, header transmission,
    /// or network admission fails or is cancelled.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let err_facts = Arc::clone(&facts);
        self.begin_scoped_inner(target, deadline, cancel, facts, expected_scope)
            .await
            .map_err(|failure| record_protocol_failure(&err_facts, failure, "vmess"))
    }

    async fn begin_scoped_inner(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|state| {
            state.security = Some(crate::VlessRawSecurity::Plain);
            state.body_mode = Some(crate::VlessRawBodyMode::Vmess);
        });
        let resolved_target = resolve_server_target(
            &self.server,
            &self.platform,
            deadline,
            cancel,
            expected_scope,
        )
        .await
        .map_err(|error| facts.fail(error))?;
        let crate::server_resolution::ResolvedServerTarget::Socket {
            candidates, scope, ..
        } = resolved_target
        else {
            return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Internal)));
        };
        let paired: Vec<(SocketAddr, Option<IpAddr>)> = candidates
            .iter()
            .map(|&addr| (addr, self.source.filter(|s| s.is_ipv4() == addr.is_ipv4())))
            .collect();
        let anti_dpi = self.platform.effective_tcp_anti_dpi(false, None, None);
        let (socket, lease, reservation) = connect_plain_tcp_platform_candidates(
            &self.platform,
            PlatformNetworkPurpose::VmessRawTcp,
            &paired,
            deadline,
            scope,
            cancel,
            &facts,
            anti_dpi.is_some(),
        )
        .await
        .map_err(|error| facts.fail(error))?;
        facts.update(|state| state.tcp_or_tls_ready_at = state.tcp_connected_at);

        // Session randomness and the authenticated request header are local to
        // this dispatch. Preparation above never constructs a ClientSession.
        let destination = wire_destination(target);
        let session = self.build_client_session(&destination).map_err(|_| {
            facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::MalformedVmess,
            ))
        })?;
        let (header, upload, response) = session.into_parts();
        let io = RawIo::with_tcp_socket(
            RawIo::from_platform_tcp(socket, anti_dpi),
            lease,
            reservation,
        );
        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            scope,
            io.network_lease().cloned(),
            true,
        );
        let outer_facts = Arc::clone(&facts);
        let mut io = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
            .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
            .with_establishment_admission(admission.clone());
        let request_buffer =
            LiveGuard::with_amount(&self.counters.request_buffers, header.capacity());
        let hs_deadline = self
            .platform
            .handshake_timeout()
            .map_or(deadline, |hs| {
                crate::deadline::constrain_deadline(deadline, Instant::now(), hs)
            });
        let result = {
            let send = send_header(&mut io, &header, &facts, &self.counters);
            tokio::pin!(send);
            tokio::select! {
                biased;
                () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(hs_deadline.into()) => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                result = &mut send => result,
            }
        };
        drop(header);
        drop(request_buffer);
        result.map_err(|error| facts.fail(error))?;
        facts.update(|state| state.request_submitted_at = Some(Instant::now()));
        let (reader, writer) = split_vmess(io, upload, response, facts, Arc::clone(&self.counters));
        admission.commit().map_err(|error| {
            outer_facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            ))
        })?;
        Ok(RawUploadReady::Vless(VlessRawUploadReady {
            reader,
            writer,
            #[cfg(feature = "transport-ws")]
            maintenance: None,
        }))
    }
}

fn wire_destination(target: &Destination) -> WireDestination {
    let address = match target.host() {
        Host::Ip(IpAddr::V4(address)) => Address::Ipv4(*address),
        Host::Ip(IpAddr::V6(address)) => Address::Ipv6(*address),
        Host::Domain(domain) => Address::Domain(domain.as_str().to_owned()),
    };
    WireDestination::new(address, target.port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

    use crate::{AllowAllSocketPolicy, PlatformNetworkCoverage, PlatformNetworkReport};

    struct NoDns;

    impl Resolver for NoDns {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            panic!("VMess prepare must not perform DNS")
        }
    }

    fn outbound() -> weneed_config_adapter::CoreConfigPlan {
        parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "outbound":[{
                    "protocol":"vmess","tag":"proxy",
                    "server":{"address":"node.invalid","port":443},
                    "settings":{
                        "uuid":"00112233-4455-6677-8899-aabbccddeeff",
                        "cipher":"chacha20-poly1305"
                    },
                    "transport":{"type":"tcp"},
                    "security":{"type":"none"}
                }],
                "route":{"final":"proxy"}
            }"#,
        )
        .unwrap()
    }

    fn platform(coverage: PlatformNetworkCoverage) -> PlatformNetwork {
        PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
    }

    #[test]
    fn prepare_has_no_dns_socket_or_session_randomness_side_effects() {
        let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VmessRawTcp);
        assert!(!coverage.supports(PlatformNetworkPurpose::VlessRawTcp));
        let platform = platform(coverage);
        let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns));
        let endpoint = VmessRawEndpoint::prepare(
            &outbound().outbounds()[0],
            platform.clone(),
            Arc::new(RawCounters::default()),
            Some(backend),
            Arc::new(FirstAddress),
        )
        .unwrap();
        assert_eq!(endpoint.security, Security::ChaCha20Poly1305);
        assert_eq!(platform.report(), PlatformNetworkReport::default());
    }

    #[test]
    fn vless_coverage_does_not_implicitly_cover_vmess() {
        let platform =
            platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp));
        let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns));
        let Err(error) = VmessRawEndpoint::prepare(
            &outbound().outbounds()[0],
            platform.clone(),
            Arc::new(RawCounters::default()),
            Some(backend),
            Arc::new(FirstAddress),
        ) else {
            panic!("VLESS-only coverage must reject VMess")
        };
        assert_eq!(
            error,
            VmessRawPrepareError::Platform(PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::VmessRawTcp,
            })
        );
        assert_eq!(platform.report(), PlatformNetworkReport::default());
    }

    #[test]
    fn vmess_raw_client_session_honors_ntp_clock_offset() {
        use weneed_vmess_wire::{AuthIdDecipher, AuthIdDecodeOutcome, cmd_key};

        let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VmessRawTcp);
        let platform = platform(coverage);
        let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns));
        let mut endpoint = VmessRawEndpoint::prepare(
            &outbound().outbounds()[0],
            platform,
            Arc::new(RawCounters::default()),
            Some(backend),
            Arc::new(FirstAddress),
        )
        .unwrap();

        let clock = Arc::new(crate::ntp_sync::NtpClock::new(true));
        let host_ms = crate::ntp_sync::system_now_unix_ms();
        let offset_secs: i64 = 7200;
        clock.apply_sample(offset_secs * 1000, host_ms, 4);
        endpoint.set_ntp_clock(Some(Arc::clone(&clock)));

        let dest = WireDestination::new(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), 443);
        let (header, _, _) = endpoint.build_client_session(&dest).unwrap().into_parts();
        let auth_id: [u8; 16] = header[..16].try_into().unwrap();
        let decipher = AuthIdDecipher::from_cmd_key(&cmd_key(&endpoint.uuid));

        let shifted_now = clock.now_unix_ms().div_euclid(1000);
        let unshifted_now = host_ms.div_euclid(1000);

        // Positive: AuthID timestamp matches the NTP-adjusted clock.
        assert!(matches!(
            decipher.decode(&auth_id, shifted_now, 120),
            AuthIdDecodeOutcome::Matched { timestamp, .. } if timestamp.abs_diff(shifted_now) <= 5
        ));
        // Negative: AuthID timestamp is rejected against the unshifted host clock.
        assert!(matches!(
            decipher.decode(&auth_id, unshifted_now, 120),
            AuthIdDecodeOutcome::TimestampOutOfWindow { .. }
        ));
    }
}
