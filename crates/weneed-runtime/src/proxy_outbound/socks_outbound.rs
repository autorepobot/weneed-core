// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "udp-relay")]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use weneed_config_adapter::{
    OutboundHandlerPlan, OutboundProtocolPlan, SocksOutboundPlan, SocksOutboundVersion,
    SocksUdpEncoding,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination, DomainName, Host, ResolveQuery};

#[cfg(feature = "udp-relay")]
use crate::dial_detour::PlatformNetworkDetourExt as _;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::RawUploadReady;
use crate::tcp_dispatcher::check_dispatch_lifetime;
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};
#[cfg(unix)]
use crate::unix_outbound::UnixDialBuffers;
use crate::vless_raw_io::{self, EstablishmentAdmission, OwnedRawIo};
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::ws_resolution::ResolutionBlockingBridge;
use crate::{CoreVlessClientConfig, PlatformNetwork, PlatformNetworkPurpose};

#[cfg(feature = "udp-relay")]
use super::socks_udp::{SocksUdpConnectionKind, encode_uot_v1_dest, map_raw_failure_to_tun_udp};
use super::socks_udp::{
    encode_socks5_dest, is_socks4a_sentinel_v4, map_dispatch_deadline, read_exact_deadline,
    reject_socks4a_sentinel_target, write_all_deadline,
};
#[cfg(feature = "udp-relay")]
use super::{SING_UOT_V1_DOMAIN, SING_UOT_V2_DOMAIN, TargetDialMeta, select_dial_source};
use super::{
    OuterTransportSecurity, ProxyPhysicalServer, ProxyPhysicalServerInit, ProxyRawReader,
    ProxyStreamReader, ProxyStreamWriter, ProxyTargetDial, ProxyUploadReady,
    map_resolve_failure, prepare_legacy_source,
};

enum SocksConnectPlan<'a> {
    V4(Ipv4Addr),
    V4aIpv4(Ipv4Addr),
    V4aDomain(&'a str),
    V5,
}

enum Socks4Target<'a> {
    Ipv4(Ipv4Addr),
    Domain(&'a str),
}

#[cfg(feature = "udp-relay")]
struct SocksUdpControlCtx {
    owned: OwnedRawIo,
    lease: crate::PathLease,
    meta: TargetDialMeta,
    scope: Option<crate::ResolverScope>,
}

#[derive(Clone)]
pub(crate) struct SocksOutboundEndpoint {
    pub(super) plan: SocksOutboundPlan,
    pub(super) server: ProxyPhysicalServer,
    #[cfg(unix)]
    pub(super) unix_buffers: UnixDialBuffers,
    #[cfg(feature = "udp-relay")]
    pub(super) ip_strategy: Option<weneed_config_adapter::NativeDnsIpStrategy>,
    pub(super) legacy_source: Option<IpAddr>,
    pub(super) security: OuterTransportSecurity,
    pub(super) platform: PlatformNetwork,
    pub(super) counters: Arc<RawCounters>,
    pub(super) resolution_backend: Option<ServerResolutionBackend>,
    pub(super) selector: Arc<dyn AddressSelector>,
}

impl SocksOutboundEndpoint {
    pub(crate) fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        counters: Arc<RawCounters>,
        resolution_backend: Option<ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
    ) -> Result<Self, VlessRawPrepareError> {
        let OutboundProtocolPlan::Socks(plan) = outbound.protocol() else {
            return Err(VlessRawPrepareError::Unsupported("non-SOCKS outbound"));
        };
        let (security, purpose) =
            OuterTransportSecurity::prepare(outbound, &platform, client, &[b"h2", b"http/1.1"])?;
        OuterTransportSecurity::validate_tcp_purpose(
            &platform,
            purpose,
            plan.endpoint().is_unix(),
        )?;
        if plan.udp_relay() && plan.udp_encoding() == Some(SocksUdpEncoding::Native) {
            platform
                .validate_coverage(&[PlatformNetworkPurpose::FreedomUdp])
                .map_err(VlessRawPrepareError::Platform)?;
        }
        let legacy_source = prepare_legacy_source(outbound)?;
        let dial_options = outbound.dial_options();
        let server = ProxyPhysicalServer::prepare(ProxyPhysicalServerInit {
            endpoint: plan.endpoint(),
            dial_options,
            named_resolver: plan.domain_resolver(),
            backend: resolution_backend.clone(),
            selector: Arc::clone(&selector),
            authority: platform.network_authority().clone(),
        })?;
        Ok(Self {
            plan: plan.clone(),
            server,
            #[cfg(unix)]
            unix_buffers: UnixDialBuffers::from_dial_options(dial_options),
            #[cfg(feature = "udp-relay")]
            ip_strategy: dial_options.ip_strategy,
            legacy_source,
            security,
            platform,
            counters,
            resolution_backend,
            selector,
        })
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) const fn supports_udp(&self) -> bool {
        self.plan.udp_relay() && matches!(self.plan.version(), SocksOutboundVersion::V5)
    }

    pub(crate) const fn supports_tcp(&self) -> bool {
        self.plan.tcp_relay()
    }

    async fn perform_socks_tcp_handshake(
        &self,
        owned: &mut OwnedRawIo,
        connect_plan: SocksConnectPlan<'_>,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<(), VlessRawFailure> {
        match connect_plan {
            SocksConnectPlan::V4(ipv4) | SocksConnectPlan::V4aIpv4(ipv4) => {
                self.handshake_socks4(
                    owned,
                    Socks4Target::Ipv4(ipv4),
                    target.port(),
                    deadline,
                    cancel,
                    facts,
                )
                .await
            }
            SocksConnectPlan::V4aDomain(domain) => {
                self.handshake_socks4(
                    owned,
                    Socks4Target::Domain(domain),
                    target.port(),
                    deadline,
                    cancel,
                    facts,
                )
                .await
            }
            SocksConnectPlan::V5 => {
                self.handshake_socks5_auth(owned, deadline, cancel, facts)
                    .await?;
                let _bound = self
                    .handshake_socks5_command(owned, 0x01, target, deadline, cancel, facts)
                    .await?;
                Ok(())
            }
        }
    }

    pub(crate) async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let _attempt = LiveGuard::new(&self.counters.attempts);
        if !self.supports_tcp() {
            return Err(facts.fail(VlessRawFailure::new(
                Phase::Connect,
                Kind::Io(io::ErrorKind::Unsupported),
            )));
        }
        check_dispatch_lifetime(deadline, cancel).map_err(map_dispatch_deadline)?;
        reject_socks4a_sentinel_target(target).map_err(|f| facts.fail(f))?;

        let connect_plan = match self.plan.version() {
            SocksOutboundVersion::V4 => SocksConnectPlan::V4(
                self.resolve_socks4_target(target, deadline, cancel, expected_scope)
                    .await
                    .map_err(|f| facts.fail(f))?,
            ),
            SocksOutboundVersion::V4a => match target.host() {
                Host::Ip(IpAddr::V4(v4)) => SocksConnectPlan::V4aIpv4(*v4),
                Host::Domain(domain) => SocksConnectPlan::V4aDomain(domain.as_str()),
                Host::Ip(IpAddr::V6(_)) => {
                    return Err(facts.fail(VlessRawFailure::new(
                        Phase::RequestHeader,
                        Kind::Io(io::ErrorKind::Unsupported),
                    )));
                }
            },
            SocksOutboundVersion::V5 => SocksConnectPlan::V5,
        };

        let dial = ProxyTargetDial {
            server_plan: &self.server,
            platform: &self.platform,
            legacy_source: self.legacy_source,
            dial_sources: self.plan.dial_sources(),
            #[cfg(unix)]
            unix_buffers: self.unix_buffers,
            scope: expected_scope,
            deadline,
            cancel,
            facts: &facts,
            counters: &self.counters,
        };
        let (io, _, scope) = self
            .security
            .connect_target(&dial)
            .await
            .map_err(|f| facts.fail(f))?;
        let lease = io.network_lease().cloned();
        let network_lease_id = lease.as_ref().map(crate::PathLease::id);
        #[cfg(feature = "tun-tcp")]
        if let Some(lease) = &lease {
            facts.install_network_cancellation_probe(lease.cancellation_probe());
        }
        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            scope,
            lease,
            true,
        );
        let mut owned = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
            .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
            .with_establishment_admission(admission.clone());

        self.perform_socks_tcp_handshake(&mut owned, connect_plan, target, deadline, cancel, &facts)
            .await
            .map_err(|f| facts.fail(f))?;
        admission.commit().map_err(|e| facts.fail(super::proxy_admission_failure(e)))?;

        let (reader, writer) = vless_raw_io::split_body(
            owned,
            vless_raw_io::RawResponseOwner::Direct,
            vless_raw_io::RawBodyReader::Plain,
            vless_raw_io::RawBodyWriter::Plain,
            None,
            Arc::clone(&facts),
            Arc::clone(&self.counters),
            self.security.raw_security(),
        );
        Ok(RawUploadReady::External(Box::new(ProxyUploadReady {
            reader: ProxyStreamReader::Raw(Box::new(ProxyRawReader {
                inner: reader,
                prefix: Bytes::new(),
                facts,
            })),
            writer: ProxyStreamWriter::Raw(Box::new(writer)),
            network_lease_id,
        })))
    }

    pub(super) async fn resolve_socks4_target(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<Ipv4Addr, VlessRawFailure> {
        match target.host() {
            Host::Ip(IpAddr::V4(v4)) => {
                if is_socks4a_sentinel_v4(*v4) {
                    return Err(VlessRawFailure::new(
                        Phase::RequestHeader,
                        Kind::Io(io::ErrorKind::InvalidInput),
                    ));
                }
                Ok(*v4)
            }
            Host::Ip(IpAddr::V6(_)) => Err(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Io(io::ErrorKind::Unsupported),
            )),
            Host::Domain(domain) => {
                let backend = self.resolution_backend.clone().ok_or_else(|| {
                    VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)
                })?;
                let authority = self.platform.network_authority();
                let scope = expected_scope.unwrap_or_else(|| authority.resolver_scope());
                let domain_c = domain.clone();
                let named = self.plan.domain_resolver();
                let cancel_c = cancel.clone();
                let bridge = ResolutionBlockingBridge::default();
                let mut ips = bridge
                    .run(deadline, cancel, move || {
                        backend.lookup_with_context_selected(
                            &domain_c,
                            ResolveQuery::IPV4,
                            named,
                            deadline,
                            &cancel_c,
                            Some(scope),
                        )
                    })
                    .await
                    .map_err(|err| map_resolve_failure(&err, authority, scope))?;
                ips.dedup();
                let v4s: Vec<IpAddr> = ips
                    .into_iter()
                    .filter_map(|ip| match ip.to_canonical() {
                        IpAddr::V4(v4) if !is_socks4a_sentinel_v4(v4) => Some(IpAddr::V4(v4)),
                        _ => None,
                    })
                    .collect();
                if v4s.is_empty() {
                    return Err(VlessRawFailure::new(
                        Phase::RequestHeader,
                        Kind::Io(io::ErrorKind::HostUnreachable),
                    ));
                }
                let idx = self.selector.select(&v4s);
                let Some(IpAddr::V4(v4)) = v4s.get(idx).copied() else {
                    return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
                };
                Ok(v4)
            }
        }
    }

    async fn handshake_socks4(
        &self,
        io: &mut OwnedRawIo,
        target: Socks4Target<'_>,
        port: u16,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<(), VlessRawFailure> {
        let mut req = Vec::with_capacity(64);
        req.push(0x04);
        req.push(0x01); // CONNECT
        req.extend_from_slice(&port.to_be_bytes());
        match target {
            Socks4Target::Ipv4(v4) => {
                req.extend_from_slice(&v4.octets());
                if let Some(user) = self.plan.username() {
                    req.extend_from_slice(user.as_bytes());
                }
                req.push(0x00);
            }
            Socks4Target::Domain(dom) => {
                let bytes = dom.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 || bytes.contains(&0) {
                    return Err(VlessRawFailure::new(
                        Phase::RequestHeader,
                        Kind::Io(io::ErrorKind::InvalidInput),
                    ));
                }
                req.extend_from_slice(&[0, 0, 0, 1]);
                if let Some(user) = self.plan.username() {
                    req.extend_from_slice(user.as_bytes());
                }
                req.push(0x00);
                req.extend_from_slice(bytes);
                req.push(0x00);
            }
        }
        write_all_deadline(io, &req, deadline, cancel, Phase::RequestHeader).await?;
        facts.update(|s| s.request_submitted_at = Some(Instant::now()));

        let mut reply = [0u8; 8];
        read_exact_deadline(io, &mut reply, deadline, cancel, Phase::ResponseHeader).await?;
        if !matches!(reply[0], 0x00 | 0x04) {
            return Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                Kind::ProtocolVersion,
            ));
        }
        if reply[1] != 0x5A {
            return Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                if reply[1] == 0x5D {
                    Kind::Authentication
                } else {
                    Kind::Io(io::ErrorKind::ConnectionRefused)
                },
            ));
        }
        facts.update(|s| s.response_validated_at = Some(Instant::now()));
        Ok(())
    }

    pub(super) async fn handshake_socks5_auth(
        &self,
        io: &mut OwnedRawIo,
        deadline: Instant,
        cancel: &CancellationToken,
        _facts: &Arc<RawSessionFacts>,
    ) -> Result<(), VlessRawFailure> {
        let greeting: &[u8] = if self.plan.username().is_some() {
            &[0x05, 0x02, 0x00, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        write_all_deadline(io, greeting, deadline, cancel, Phase::Authentication).await?;
        let mut choice = [0u8; 2];
        read_exact_deadline(io, &mut choice, deadline, cancel, Phase::Authentication).await?;
        if choice[0] != 0x05 {
            return Err(VlessRawFailure::new(
                Phase::Authentication,
                Kind::ProtocolVersion,
            ));
        }
        match choice[1] {
            0x00 => Ok(()),
            0x02 => {
                let Some(user) = self.plan.username() else {
                    return Err(VlessRawFailure::new(
                        Phase::Authentication,
                        Kind::Authentication,
                    ));
                };
                let pass = self.plan.password().unwrap_or("");
                let u_bytes = user.as_bytes();
                let p_bytes = pass.as_bytes();
                let Ok(ulen) = u8::try_from(u_bytes.len()) else {
                    return Err(VlessRawFailure::new(
                        Phase::Authentication,
                        Kind::Authentication,
                    ));
                };
                let Ok(plen) = u8::try_from(p_bytes.len()) else {
                    return Err(VlessRawFailure::new(
                        Phase::Authentication,
                        Kind::Authentication,
                    ));
                };
                let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
                auth_req.push(0x01);
                auth_req.push(ulen);
                auth_req.extend_from_slice(u_bytes);
                auth_req.push(plen);
                auth_req.extend_from_slice(p_bytes);
                write_all_deadline(io, &auth_req, deadline, cancel, Phase::Authentication).await?;
                let mut auth_reply = [0u8; 2];
                read_exact_deadline(io, &mut auth_reply, deadline, cancel, Phase::Authentication)
                    .await?;
                if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                    return Err(VlessRawFailure::new(
                        Phase::Authentication,
                        Kind::Authentication,
                    ));
                }
                Ok(())
            }
            _ => Err(VlessRawFailure::new(
                Phase::Authentication,
                Kind::Authentication,
            )),
        }
    }

    async fn read_socks5_bound_addr(
        io: &mut OwnedRawIo,
        atyp: u8,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(Host, u16), VlessRawFailure> {
        match atyp {
            0x01 => {
                let mut rest = [0u8; 6];
                read_exact_deadline(io, &mut rest, deadline, cancel, Phase::ResponseHeader).await?;
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                Ok((Host::Ip(IpAddr::V4(ip)), port))
            }
            0x04 => {
                let mut rest = [0u8; 18];
                read_exact_deadline(io, &mut rest, deadline, cancel, Phase::ResponseHeader).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rest[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                Ok((Host::Ip(IpAddr::V6(ip)), port))
            }
            0x03 => {
                let mut len = [0u8; 1];
                read_exact_deadline(io, &mut len, deadline, cancel, Phase::ResponseHeader).await?;
                let dlen = usize::from(len[0]);
                let mut rest = vec![0u8; dlen + 2];
                read_exact_deadline(io, &mut rest, deadline, cancel, Phase::ResponseHeader).await?;
                let (domain_bytes, port_bytes) = rest.split_at_checked(dlen).ok_or_else(|| {
                    VlessRawFailure::new(
                        Phase::ResponseHeader,
                        Kind::Io(io::ErrorKind::InvalidData),
                    )
                })?;
                let domain_str = std::str::from_utf8(domain_bytes).map_err(|_| {
                    VlessRawFailure::new(
                        Phase::ResponseHeader,
                        Kind::Io(io::ErrorKind::InvalidData),
                    )
                })?;
                let domain = DomainName::new(domain_str.to_owned()).map_err(|_| {
                    VlessRawFailure::new(
                        Phase::ResponseHeader,
                        Kind::Io(io::ErrorKind::InvalidData),
                    )
                })?;
                let &port_arr = port_bytes.first_chunk::<2>().ok_or_else(|| {
                    VlessRawFailure::new(
                        Phase::ResponseHeader,
                        Kind::Io(io::ErrorKind::InvalidData),
                    )
                })?;
                let port = u16::from_be_bytes(port_arr);
                Ok((Host::Domain(domain), port))
            }
            _ => Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                Kind::Io(io::ErrorKind::InvalidData),
            )),
        }
    }

    pub(super) async fn handshake_socks5_command(
        &self,
        io: &mut OwnedRawIo,
        cmd: u8,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<(Host, u16), VlessRawFailure> {
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, cmd, 0x00]);
        encode_socks5_dest(&mut req, target.host(), target.port()).map_err(|()| {
            VlessRawFailure::new(Phase::RequestHeader, Kind::Io(io::ErrorKind::InvalidInput))
        })?;
        write_all_deadline(io, &req, deadline, cancel, Phase::RequestHeader).await?;
        facts.update(|s| s.request_submitted_at = Some(Instant::now()));

        let mut head = [0u8; 4];
        read_exact_deadline(io, &mut head, deadline, cancel, Phase::ResponseHeader).await?;
        if head[0] != 0x05 {
            return Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                Kind::ProtocolVersion,
            ));
        }
        if head[1] != 0x00 {
            let kind = match head[1] {
                0x02 => Kind::Authentication,
                0x03 | 0x04 => Kind::Io(io::ErrorKind::HostUnreachable),
                0x05 => Kind::Io(io::ErrorKind::ConnectionRefused),
                _ => Kind::Io(io::ErrorKind::Other),
            };
            return Err(VlessRawFailure::new(Phase::ResponseHeader, kind));
        }
        if head[2] != 0x00 {
            return Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                Kind::Io(io::ErrorKind::InvalidData),
            ));
        }
        let bound = Self::read_socks5_bound_addr(io, head[3], deadline, cancel).await?;
        facts.update(|s| s.response_validated_at = Some(Instant::now()));
        Ok(bound)
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn resolve_udp_relay_domain(
        &self,
        domain: &DomainName,
        port: u16,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<SocketAddr>, VlessRawFailure> {
        let backend = self.resolution_backend.clone().ok_or_else(|| {
            VlessRawFailure::new(Phase::ResponseHeader, Kind::Internal)
        })?;
        let authority = self.platform.network_authority();
        let resolve_scope = scope.unwrap_or_else(|| authority.resolver_scope());
        let allow_v4 =
            self.ip_strategy != Some(weneed_config_adapter::NativeDnsIpStrategy::Ipv6Only);
        let allow_v6 =
            self.ip_strategy != Some(weneed_config_adapter::NativeDnsIpStrategy::Ipv4Only);
        let query = match (allow_v4, allow_v6) {
            (true, true) => ResolveQuery::BOTH,
            (true, false) => ResolveQuery::IPV4,
            (false, true) => ResolveQuery::IPV6,
            (false, false) => {
                return Err(VlessRawFailure::new(
                    Phase::ResponseHeader,
                    Kind::Io(io::ErrorKind::InvalidInput),
                ));
            }
        };
        let domain_c = domain.clone();
        let named = self.plan.domain_resolver();
        let cancel_c = cancel.clone();
        let bridge = ResolutionBlockingBridge::default();
        let ips = bridge
            .run(deadline, cancel, move || {
                backend.lookup_with_context_selected(
                    &domain_c,
                    query,
                    named,
                    deadline,
                    &cancel_c,
                    Some(resolve_scope),
                )
            })
            .await
            .map_err(|err| map_resolve_failure(&err, authority, resolve_scope))?;
        let mut unique = Vec::with_capacity(ips.len());
        for raw in ips {
            let ip = raw.to_canonical();
            if ((ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6)) && !unique.contains(&ip)
            {
                unique.push(ip);
            }
        }
        if unique.is_empty() {
            return Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                Kind::Io(io::ErrorKind::HostUnreachable),
            ));
        }
        match self.ip_strategy {
            Some(weneed_config_adapter::NativeDnsIpStrategy::PreferIpv4) => {
                unique.sort_by_key(|ip| u8::from(ip.is_ipv6()));
            }
            Some(weneed_config_adapter::NativeDnsIpStrategy::PreferIpv6) => {
                unique.sort_by_key(|ip| u8::from(ip.is_ipv4()));
            }
            _ => {}
        }
        let idx = self.selector.select(&unique).min(unique.len() - 1);
        if idx > 0 {
            unique.rotate_left(idx);
        }
        let ordered = weneed_protocols::dial_failover::select_failover_ips_with_strategy(
            &unique,
            self.ip_strategy,
        );
        if ordered.is_empty() {
            return Err(VlessRawFailure::new(
                Phase::ResponseHeader,
                Kind::Io(io::ErrorKind::HostUnreachable),
            ));
        }
        Ok(ordered
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    #[cfg(feature = "udp-relay")]
    async fn open_udp_sing_uot_v2_multi(
        &self,
        mut owned: OwnedRawIo,
        lease: crate::PathLease,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let magic = Destination::new(
            weneed_routing_core::Network::Tcp,
            Host::Domain(
                DomainName::new(SING_UOT_V2_DOMAIN.to_owned()).map_err(|_| UdpDispatchError::Wire)?,
            ),
            0,
        );
        self
            .handshake_socks5_command(&mut owned, 0x01, &magic, deadline, cancel, facts)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        let mut init = Vec::with_capacity(16);
        init.push(0x00); // isConnect = 0 (multi-target Full-Cone datagram mode)
        encode_socks5_dest(&mut init, &Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 0)
            .map_err(|()| UdpDispatchError::Wire)?;
        write_all_deadline(&mut owned, &init, deadline, cancel, Phase::RequestHeader)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        let mut fixed_addr = Vec::with_capacity(64);
        encode_uot_v1_dest(&mut fixed_addr, logical.host(), logical.port())
            .map_err(|()| UdpDispatchError::Wire)?;
        let (read, write) = tokio::io::split(owned);
        Ok(crate::udp_outbound::RuntimeUdpConnection::SocksUdp {
            lease,
            inner: SocksUdpConnectionKind::SingUotV2Multi {
                read,
                write,
                fixed_addr,
            },
        }
        .into())
    }

    #[cfg(feature = "udp-relay")]
    async fn open_udp_sing_uot_v2(
        &self,
        mut owned: OwnedRawIo,
        lease: crate::PathLease,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let magic = Destination::new(
            weneed_routing_core::Network::Tcp,
            Host::Domain(
                DomainName::new(SING_UOT_V2_DOMAIN.to_owned()).map_err(|_| UdpDispatchError::Wire)?,
            ),
            0,
        );
        self
            .handshake_socks5_command(&mut owned, 0x01, &magic, deadline, cancel, facts)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        let mut init = Vec::with_capacity(64);
        init.push(0x01); // isConnect = 1
        encode_socks5_dest(&mut init, logical.host(), logical.port())
            .map_err(|()| UdpDispatchError::Wire)?;
        write_all_deadline(&mut owned, &init, deadline, cancel, Phase::RequestHeader)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        let (read, write) = tokio::io::split(owned);
        Ok(crate::udp_outbound::RuntimeUdpConnection::SocksUdp {
            lease,
            inner: SocksUdpConnectionKind::SingUotV2 { read, write },
        }
        .into())
    }

    #[cfg(feature = "udp-relay")]
    async fn open_udp_sing_uot_v1(
        &self,
        mut owned: OwnedRawIo,
        lease: crate::PathLease,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let magic = Destination::new(
            weneed_routing_core::Network::Tcp,
            Host::Domain(
                DomainName::new(SING_UOT_V1_DOMAIN.to_owned()).map_err(|_| UdpDispatchError::Wire)?,
            ),
            0,
        );
        self
            .handshake_socks5_command(&mut owned, 0x01, &magic, deadline, cancel, facts)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        let mut fixed_addr = Vec::with_capacity(64);
        encode_uot_v1_dest(&mut fixed_addr, logical.host(), logical.port())
            .map_err(|()| UdpDispatchError::Wire)?;
        let (read, write) = tokio::io::split(owned);
        Ok(crate::udp_outbound::RuntimeUdpConnection::SocksUdp {
            lease,
            inner: SocksUdpConnectionKind::SingUotV1 {
                read,
                write,
                fixed_addr,
            },
        }
        .into())
    }

    #[cfg(feature = "udp-relay")]
    async fn negotiate_socks5_udp_relay(
        &self,
        owned: &mut OwnedRawIo,
        meta: &TargetDialMeta,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<(Host, u16), UdpDispatchError> {
        let control_target = meta.as_ref().map(|(host, _member)| host);
        let assoc_ip = match control_target {
            Some(Host::Ip(IpAddr::V6(_))) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let assoc_dest = Destination::new(weneed_routing_core::Network::Udp, Host::Ip(assoc_ip), 0);
        let (bound_host, bound_port) = self
            .handshake_socks5_command(owned, 0x03, &assoc_dest, deadline, cancel, facts)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        if bound_port == 0 {
            return Err(UdpDispatchError::Wire);
        }
        let is_wildcard = matches!(
            &bound_host,
            Host::Ip(ip) if ip.to_canonical().is_unspecified()
        );
        let relay_host = if is_wildcard {
            control_target.cloned().ok_or(UdpDispatchError::Wire)?
        } else {
            match bound_host {
                Host::Ip(ip) => Host::Ip(ip.to_canonical()),
                Host::Domain(domain) => Host::Domain(domain),
            }
        };
        if matches!(relay_host, Host::Domain(_)) {
            self.platform.emit_runtime_warn(
                "outbound.socks",
                "SOCKS5 UDP ASSOCIATE using domain relay host fallback; forwarding UDP relay destination without local DNS",
            );
        }
        Ok((relay_host, bound_port))
    }

    #[cfg(feature = "udp-relay")]
    async fn open_udp_native(
        &self,
        mut ctrl: SocksUdpControlCtx,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let (relay_host, relay_port) = self
            .negotiate_socks5_udp_relay(&mut ctrl.owned, &ctrl.meta, deadline, cancel, facts)
            .await?;
        let mut header = vec![0x00, 0x00, 0x00];
        encode_socks5_dest(&mut header, logical.host(), logical.port())
            .map_err(|()| UdpDispatchError::Wire)?;
        let (ctrl_read, ctrl_write) = tokio::io::split(ctrl.owned);
        if let Some(detour) = self.platform.detour_dialer() {
            let locked_member = ctrl
                .meta
                .as_ref()
                .and_then(|(_target, member)| *member)
                .ok_or(UdpDispatchError::Unsupported)?;
            let udp_dest =
                Destination::new(weneed_routing_core::Network::Udp, relay_host, relay_port);
            let open = detour
                .open_udp_on_member(locked_member, udp_dest, deadline, cancel.clone())
                .await
                .map_err(UdpDispatchError::Platform)?;
            let Some(conn) = open.connection else {
                return Err(UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::RouteRejected,
                ));
            };
            let (det_reader, det_writer) = conn.split();
            return Ok(crate::udp_outbound::RuntimeUdpConnection::SocksUdp {
                lease: ctrl.lease,
                inner: SocksUdpConnectionKind::DetourNative {
                    reader: Box::new(det_reader),
                    writer: Box::new(det_writer),
                    _stream_permit: open.stream,
                    ctrl_read,
                    _ctrl_write: ctrl_write,
                    header,
                },
            }
            .into());
        }
        let relay_addrs = match relay_host {
            Host::Ip(ip) => vec![SocketAddr::new(ip.to_canonical(), relay_port)],
            Host::Domain(domain) => self
                .resolve_udp_relay_domain(&domain, relay_port, deadline, cancel, ctrl.scope)
                .await
                .map_err(map_raw_failure_to_tun_udp)?,
        };
        let udp = self.connect_udp_relay_candidates(&relay_addrs, deadline, cancel, ctrl.scope)?;
        Ok(crate::udp_outbound::RuntimeUdpConnection::SocksUdp {
            lease: ctrl.lease,
            inner: SocksUdpConnectionKind::Native {
                socket: Arc::new(udp),
                ctrl_read,
                _ctrl_write: ctrl_write,
                header,
            },
        }
        .into())
    }

    #[cfg(feature = "udp-relay")]
    pub(super) fn connect_udp_relay_candidates(
        &self,
        relay_addrs: &[SocketAddr],
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<crate::platform_network::LeasedUdpSocket, UdpDispatchError> {
        let total = relay_addrs.len();
        let mut last_err: Option<UdpDispatchError> = None;
        for (idx, &relay_addr) in relay_addrs.iter().enumerate() {
            check_dispatch_lifetime(deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
            let udp_source = match select_dial_source(
                self.legacy_source,
                self.plan.dial_sources(),
                relay_addr,
            ) {
                Ok(source) => source,
                Err(err) => {
                    let mapped = map_raw_failure_to_tun_udp(err);
                    if weneed_protocols::dial_failover::is_local_unreachable_vless_failure(&err)
                        && idx + 1 < total
                    {
                        last_err = Some(mapped);
                        continue;
                    }
                    return Err(mapped);
                }
            };
            match self.platform.connect_udp_with_lease(
                PlatformNetworkPurpose::FreedomUdp,
                relay_addr,
                udp_source,
                deadline,
                cancel,
                scope,
            ) {
                Ok(udp) => return Ok(udp),
                Err(err) => {
                    if weneed_protocols::dial_failover::is_local_unreachable_platform_error(&err)
                        && idx + 1 < total
                    {
                        last_err = Some(UdpDispatchError::Platform(err));
                        continue;
                    }
                    return Err(UdpDispatchError::Platform(err));
                }
            }
        }
        Err(last_err.unwrap_or(UdpDispatchError::Io(io::ErrorKind::HostUnreachable)))
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) async fn open_udp_with_mode(
        &self,
        logical: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        if !self.supports_udp() {
            return Err(UdpDispatchError::Unsupported);
        }
        check_dispatch_lifetime(deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
        reject_socks4a_sentinel_target(logical).map_err(map_raw_failure_to_tun_udp)?;

        let facts = Arc::new(RawSessionFacts::new());
        let _attempt = LiveGuard::new(&self.counters.attempts);
        let dial = ProxyTargetDial {
            server_plan: &self.server,
            platform: &self.platform,
            legacy_source: self.legacy_source,
            dial_sources: self.plan.dial_sources(),
            #[cfg(unix)]
            unix_buffers: self.unix_buffers,
            scope: expected_scope,
            deadline,
            cancel,
            facts: &facts,
            counters: &self.counters,
        };
        let (io, meta, scope) = self
            .security
            .connect_target(&dial)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;
        let lease = io.network_lease().cloned().ok_or(UdpDispatchError::Unsupported)?;
        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            scope,
            Some(lease.clone()),
            true,
        );
        let mut owned = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
            .map_err(UdpDispatchError::from)?
            .with_establishment_admission(admission.clone());

        self.handshake_socks5_auth(&mut owned, deadline, cancel, &facts)
            .await
            .map_err(map_raw_failure_to_tun_udp)?;

        let encoding = self.plan.udp_encoding().unwrap_or(SocksUdpEncoding::Native);
        let connection = match encoding {
            SocksUdpEncoding::SingUotV2 if allow_multi_target => {
                self.open_udp_sing_uot_v2_multi(owned, lease, logical, deadline, cancel, &facts)
                    .await
            }
            SocksUdpEncoding::SingUotV2 => {
                self.open_udp_sing_uot_v2(owned, lease, logical, deadline, cancel, &facts)
                    .await
            }
            SocksUdpEncoding::SingUotV1 => {
                self.open_udp_sing_uot_v1(owned, lease, logical, deadline, cancel, &facts)
                    .await
            }
            SocksUdpEncoding::Native => {
                self.open_udp_native(
                    SocksUdpControlCtx {
                        owned,
                        lease,
                        meta,
                        scope,
                    },
                    logical,
                    deadline,
                    cancel,
                    &facts,
                )
                .await
            }
        }?;
        admission.commit()
            .map_err(super::proxy_admission_failure)
            .map_err(map_raw_failure_to_tun_udp)?;
        Ok(connection)
    }
}

impl fmt::Debug for SocksOutboundEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksOutboundEndpoint")
            .field("version", &self.plan.version())
            .field("tcp_relay", &self.plan.tcp_relay())
            .field("udp_relay", &self.plan.udp_relay())
            .finish_non_exhaustive()
    }
}
