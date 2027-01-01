// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound UDP socket creation, binding, and leased UDP preparation on [`PlatformNetwork`].

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::Instant;

use socket2::{Protocol, SockAddr, Type};
use weneed_reality_server_flight::CancellationToken;

use super::connect_attempt::{
    check_lifetime, check_lifetime_counted, selected_lease_source, selected_path_source,
};
#[cfg(any(
    feature = "udp-relay",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "quic",
    feature = "transport-xhttp"
))]
use super::connect_attempt::check_lifetime_with_lease;
use super::socket_options::OutboundSocketOptionContext;
#[cfg(any(
    feature = "udp-relay",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "quic",
    feature = "transport-xhttp"
))]
use super::{ConnectedUdpPurpose, OutboundSocket, PreparedUdpSocket};
#[cfg(any(feature = "udp-relay", feature = "transport-mkcp"))]
use super::LeasedUdpSocket;
use super::{
    PlatformAddressFamily, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
    PlatformSocketKind,
};

#[derive(Clone, Copy, Default)]
struct UdpBindOptions {
    dual_stack_ipv6_only: Option<bool>,
    reuse_addr: bool,
    rx_buffer_bytes: Option<usize>,
    tx_buffer_bytes: Option<usize>,
    explicit_needs_freebind: bool,
    target_ip: Option<IpAddr>,
}

#[cfg(any(
    feature = "udp-relay",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "quic",
    feature = "transport-xhttp"
))]
#[derive(Clone, Copy)]
struct UdpDialLifetime<'a> {
    deadline: Instant,
    cancellation: &'a CancellationToken,
    scope: Option<crate::ResolverScope>,
}

fn merge_udp_bind_source(bind_address: SocketAddr, source: Option<IpAddr>) -> SocketAddr {
    match (bind_address, source) {
        (SocketAddr::V6(orig), None) => SocketAddr::V6(orig),
        (SocketAddr::V6(orig), Some(IpAddr::V6(src))) if src == *orig.ip() => SocketAddr::V6(orig),
        (SocketAddr::V6(orig), Some(IpAddr::V6(src))) => {
            let scope = if src.is_unicast_link_local() {
                orig.scope_id()
            } else {
                0
            };
            SocketAddr::V6(std::net::SocketAddrV6::new(
                src,
                orig.port(),
                orig.flowinfo(),
                scope,
            ))
        }
        (orig, Some(src)) => SocketAddr::new(src, orig.port()),
        (orig, None) => orig,
    }
}

impl PlatformNetwork {
    /// Create, protect, and bind one nonblocking UDP socket.
    ///
    /// # Errors
    ///
    /// Returns a stable coverage, cancellation, deadline, policy, create, or
    /// bind category. Only UDP purposes are accepted.
    pub fn create_bound_udp(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<UdpSocket, PlatformNetworkError> {
        self.create_bound_udp_for_query(purpose, bind_address, deadline, cancellation)
            .map(|(socket, _lease)| socket)
    }

    /// Creates, protects, and binds one UDP socket with explicit dual-stack, reuse, and buffer options.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on lifetime expiration, policy denial, admission, or socket bind failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "public UDP bind API exposes dual-stack, reuse, buffer sizing, and lifetime parameters explicitly"
    )]
    pub fn create_bound_udp_with_options(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        dual_stack_ipv6_only: Option<bool>,
        reuse_addr: bool,
        rx_buffer_bytes: Option<usize>,
        tx_buffer_bytes: Option<usize>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<(UdpSocket, Option<crate::PathLease>), PlatformNetworkError> {
        self.create_bound_udp_with_options_for_target(
            purpose,
            bind_address,
            dual_stack_ipv6_only,
            reuse_addr,
            rx_buffer_bytes,
            tx_buffer_bytes,
            deadline,
            cancellation,
            None,
        )
    }

    /// Creates, protects, and binds one UDP socket with explicit socket options and target IP hint.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on lifetime expiration, policy denial, admission, or socket bind failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "public target-aware UDP bind API extends create_bound_udp_with_options with optional target_ip"
    )]
    pub fn create_bound_udp_with_options_for_target(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        dual_stack_ipv6_only: Option<bool>,
        reuse_addr: bool,
        rx_buffer_bytes: Option<usize>,
        tx_buffer_bytes: Option<usize>,
        deadline: Instant,
        cancellation: &CancellationToken,
        target_ip: Option<IpAddr>,
    ) -> Result<(UdpSocket, Option<crate::PathLease>), PlatformNetworkError> {
        self.create_bound_udp_configured(
            purpose,
            bind_address,
            UdpBindOptions {
                dual_stack_ipv6_only,
                reuse_addr,
                rx_buffer_bytes,
                tx_buffer_bytes,
                explicit_needs_freebind: false,
                target_ip,
            },
            deadline,
            cancellation,
            None,
        )
    }

    /// Creates and binds one UDP socket for DNS/query operations, returning any committed path lease.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on admission, policy, or socket bind failure.
    pub fn create_bound_udp_for_query(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<(UdpSocket, Option<crate::PathLease>), PlatformNetworkError> {
        self.create_bound_udp_for_query_scoped(purpose, bind_address, deadline, cancellation, None)
    }

    /// Creates and binds one UDP socket scoped to an optional [`crate::ResolverScope`].
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on admission, policy, or socket bind failure.
    pub fn create_bound_udp_for_query_scoped(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<(UdpSocket, Option<crate::PathLease>), PlatformNetworkError> {
        let lease = self.socket_path_lease_scoped(None, scope)?;
        self.create_bound_udp_checked(
            purpose,
            bind_address,
            deadline,
            cancellation,
            lease.as_ref(),
        )
    }

    fn create_bound_udp_checked(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        deadline: Instant,
        cancellation: &CancellationToken,
        supplied_lease: Option<&crate::PathLease>,
    ) -> Result<(UdpSocket, Option<crate::PathLease>), PlatformNetworkError> {
        self.create_bound_udp_configured(
            purpose,
            bind_address,
            UdpBindOptions::default(),
            deadline,
            cancellation,
            supplied_lease,
        )
    }

    fn direct_udp_binding(
        &self,
        requested: Option<IpAddr>,
        ipv4: bool,
    ) -> Result<(Option<crate::PathLease>, Option<IpAddr>), PlatformNetworkError> {
        let candidate = self.authority.begin_candidate()
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let source = selected_path_source(candidate.path(), requested, ipv4)?;
        let lease = self.authority.commit_udp_binding(candidate, source, requested.is_some())
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        // Apply the same per-instance path validation as for supplied leases.
        Ok((self.socket_path_lease(Some(&lease))?, source))
    }

    fn create_bound_udp_configured(
        &self,
        purpose: PlatformNetworkPurpose,
        bind_address: SocketAddr,
        options: UdpBindOptions,
        deadline: Instant,
        cancellation: &CancellationToken,
        supplied_lease: Option<&crate::PathLease>,
    ) -> Result<(UdpSocket, Option<crate::PathLease>), PlatformNetworkError> {
        check_lifetime(deadline, cancellation)?;
        if purpose.socket_kind() != PlatformSocketKind::Udp {
            return Err(PlatformNetworkError::PurposeKindMismatch);
        }
        if let Some(ip) = options.target_ip {
            self.check_tun_self_loop(ip)?;
        }
        self.ensure_covered(purpose)?;
        let mut needs_freebind = options.explicit_needs_freebind;
        let requested = (!bind_address.ip().is_unspecified()).then_some(bind_address.ip());
        let (requested, cfg_freebind) = if requested.is_none() && bind_address.port() == 0 {
            self.resolve_outbound_bind_source(None, bind_address.is_ipv4())
        } else {
            (requested, false)
        };
        needs_freebind |= cfg_freebind;
        let (path_lease, source) = if purpose == PlatformNetworkPurpose::FreedomUdp
            && options.target_ip.is_some()
            && supplied_lease.is_none()
            && self.inner.policy.requires_network_path()
        {
            self.direct_udp_binding(requested, bind_address.is_ipv4())?
        } else {
            let lease = self.socket_path_lease(supplied_lease)?;
            let source = lease.as_ref().map_or(Ok(requested), |lease| {
                selected_lease_source(lease, requested, bind_address.is_ipv4())
            })?;
            (lease, source)
        };
        if source.is_some_and(|source| source.is_ipv4() != bind_address.is_ipv4()) {
            return Err(PlatformNetworkError::SourceFamilyMismatch);
        }
        let bind_address = merge_udp_bind_source(bind_address, source);
        let bind_address = self.resolve_link_local_bind_socket_addr(bind_address, None);
        let check = || {
            check_lifetime_counted(deadline, cancellation, &self.inner.counters)?;
            if let Some(lease) = &path_lease {
                self.authority
                    .with_path_lease_admission(lease, || ())
                    .map_err(PlatformNetworkError::NetworkAdmission)?;
            }
            Ok(())
        };
        check()?;
        let descriptor = self.descriptor(
            purpose,
            PlatformSocketKind::Udp,
            PlatformAddressFamily::from_address(bind_address),
        )?;
        let socket = self.create_socket(descriptor, Type::DGRAM, Protocol::UDP)?;
        if let Some(v6_only) = options.dual_stack_ipv6_only
            && bind_address.is_ipv6()
        {
            socket
                .set_only_v6(v6_only)
                .map_err(|error| self.counted_bind_error(&error))?;
        }
        self.apply_socket2_outbound_options(
            &socket,
            false,
            options.reuse_addr,
            options.rx_buffer_bytes,
            options.tx_buffer_bytes,
        )?;
        let socket = self.protect_socket(descriptor, socket, path_lease.as_ref())?;
        check()?;
        let has_bound_source = !bind_address.ip().is_unspecified();
        let _ = self.apply_outbound_socket_options(
            &socket,
            OutboundSocketOptionContext {
                target_ip: options
                    .target_ip
                    .or_else(|| has_bound_source.then_some(bind_address.ip())),
                family: PlatformAddressFamily::from_address(bind_address),
                kind: PlatformSocketKind::Udp,
                has_bound_source,
                needs_freebind,
                override_bind_interface: None,
            },
        )?;
        self.authority
            .with_establishment_admission(path_lease.as_ref(), None, || {
                socket.bind(&SockAddr::from(bind_address))
            })
            .map_err(PlatformNetworkError::NetworkAdmission)?
            .map_err(|error| self.counted_bind_error(&error))?;
        self.inner
            .counters
            .sockets_bound
            .fetch_add(1, Ordering::AcqRel);
        check()?;
        Ok((socket.into(), path_lease))
    }

    /// Connected client UDP, with the existing candidate publication contract.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on budget, admission, policy, bind, or connect failure.
    #[cfg(any(feature = "udp-relay", feature = "transport-mkcp"))]
    pub fn connect_udp_with_lease(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        configured_source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<LeasedUdpSocket, PlatformNetworkError> {
        self.prepare_connected_udp(
            &ConnectedUdpPurpose::Client(purpose),
            target,
            configured_source,
            UdpDialLifetime {
                deadline,
                cancellation,
                scope,
            },
            true,
        )?
        .register()
    }

    /// Prepares a connected client UDP socket for QUIC transports prior to Tokio registration.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on budget, admission, policy, bind, or connect failure.
    #[cfg(feature = "quic")]
    pub fn prepare_quic_udp(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        configured_source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        self.prepare_connected_udp(
            &ConnectedUdpPurpose::Client(purpose),
            target,
            configured_source,
            UdpDialLifetime {
                deadline,
                cancellation,
                scope,
            },
            true,
        )
    }

    /// Prepare one client UDP socket for multiple approved QUIC peers.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on budget, admission, policy, or bind failure.
    #[cfg(feature = "quic")]
    pub fn prepare_shared_quic_udp(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        configured_source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        self.prepare_connected_udp(
            &ConnectedUdpPurpose::Client(purpose),
            target,
            configured_source,
            UdpDialLifetime {
                deadline,
                cancellation,
                scope,
            },
            false,
        )
    }

    /// The inbound VLESS application socket is created by a bounded worker.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on budget, admission, policy, bind, or connect failure.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "quic",
        feature = "transport-xhttp"
    ))]
    pub fn prepare_udp_connect(
        &self,
        target: SocketAddr,
        configured_source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        self.prepare_connected_udp(
            &ConnectedUdpPurpose::ServerApplication,
            target,
            configured_source,
            UdpDialLifetime {
                deadline,
                cancellation,
                scope,
            },
            true,
        )
    }

    #[cfg(any(
        feature = "udp-relay",
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "quic",
        feature = "transport-xhttp"
    ))]
    fn prepare_connected_udp(
        &self,
        purpose: &ConnectedUdpPurpose,
        target: SocketAddr,
        configured_source: Option<IpAddr>,
        lifetime: UdpDialLifetime<'_>,
        connect_peer: bool,
    ) -> Result<PreparedUdpSocket, PlatformNetworkError> {
        let UdpDialLifetime {
            deadline,
            cancellation,
            scope,
        } = lifetime;
        check_lifetime(deadline, cancellation)?;
        self.check_tun_self_loop(target.ip())?;
        let occupancy = self.reserve_outbound_socket()?;
        let (purpose, candidate) = match purpose {
            #[cfg(any(feature = "udp-relay", feature = "transport-mkcp", feature = "quic"))]
            ConnectedUdpPurpose::Client(purpose) => (*purpose, self.authority.begin_candidate_scoped(scope)),
            #[cfg(any(
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "quic",
                feature = "transport-xhttp"
            ))]
            ConnectedUdpPurpose::ServerApplication => (
                PlatformNetworkPurpose::FreedomUdp,
                self.authority.begin_server_udp_candidate(scope),
            ),
        };
        let lease = self
            .authority
            .commit_candidate(candidate.map_err(PlatformNetworkError::NetworkAdmission)?)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let (configured_source, needs_freebind) =
            self.resolve_outbound_bind_source(configured_source, target.is_ipv4());
        let source = selected_lease_source(&lease, configured_source, target.is_ipv4())?;
        let family = PlatformAddressFamily::from_address(target);
        if source.is_some_and(|source| source.is_ipv4() != target.is_ipv4()) {
            return Err(PlatformNetworkError::SourceFamilyMismatch);
        }
        let (target, link_local_iface) = self
            .resolve_socket_addr_scope_id(target, None)
            .map_err(|error| {
                self.inner.counters.fail(
                    super::FailureOrigin::Begin,
                    PlatformNetworkError::Bind {
                        kind: super::PlatformIoErrorKind::from_io_error(&error),
                    },
                )
            })?;
        let selected_platform = if let Some(ref iface) = link_local_iface {
            #[cfg(not(target_os = "freebsd"))]
            {
                std::borrow::Cow::Owned(self.with_interface_override(iface))
            }
            #[cfg(target_os = "freebsd")]
            {
                let _ = iface;
                std::borrow::Cow::Borrowed(self)
            }
        } else {
            self.select_udp_outbound_platform(None, target.ip())?
        };
        let target_scope = match target {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => Some(v6.scope_id()),
            _ => None,
        };
        let local_bind_addr = selected_platform.resolve_link_local_bind_socket_addr(
            SocketAddr::new(source.unwrap_or_else(|| family.wildcard()), 0),
            target_scope,
        );
        let (socket, _physical_lease) = selected_platform.create_bound_udp_configured(
            purpose,
            local_bind_addr,
            UdpBindOptions {
                explicit_needs_freebind: needs_freebind,
                target_ip: Some(target.ip()),
                ..UdpBindOptions::default()
            },
            deadline,
            cancellation,
            Some(&lease),
        )?;
        check_lifetime_with_lease(deadline, cancellation, Some(&lease))?;
        if connect_peer {
            self.inner.counters.connects_started.fetch_add(1, Ordering::AcqRel);
            self.authority
                .with_establishment_admission(Some(&lease), scope, || socket.connect(target))
                .map_err(PlatformNetworkError::NetworkAdmission)?
                .map_err(|error| PlatformNetworkError::Connect {
                    kind: super::PlatformIoErrorKind::from_io_error(&error),
                })?;
            self.inner.counters.connects_completed.fetch_add(1, Ordering::AcqRel);
            check_lifetime_with_lease(deadline, cancellation, Some(&lease))?;
        }
        Ok(PreparedUdpSocket::new(
            OutboundSocket::new(socket, occupancy),
            lease,
            self.authority.clone(),
            deadline,
            cancellation.clone(),
        )
        .with_udp_noise_target(self.effective_udp_noise(false, None), target, connect_peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun_subnets::ActiveTunSubnets;
    use crate::PlatformPolicyError;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    #[tokio::test]
    async fn udp_connect_and_bound_udp_enforce_tun_self_loop_guard() {
        let subnets = ActiveTunSubnets::default();
        subnets.set_runtime("test-tun", None, &[(Ipv4Addr::new(198, 18, 0, 1), 16)], &[]);
        let net = PlatformNetwork::default().with_active_tun_subnets(subnets);
        let deadline = Instant::now() + Duration::from_secs(2);
        let cancel = CancellationToken::new();

        // Negative: target inside active TUN subnet (198.18.0.0/16) is denied on create_bound_udp_with_options_for_target.
        let tun_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42));
        let bound_err = net
            .create_bound_udp_with_options_for_target(
                PlatformNetworkPurpose::FreedomUdp,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                None,
                false,
                None,
                None,
                deadline,
                &cancel,
                Some(tun_ip),
            )
            .unwrap_err();
        assert!(
            matches!(
                bound_err,
                PlatformNetworkError::PolicyDenied {
                    reason: PlatformPolicyError::Denied
                }
            ),
            "expected PolicyDenied for TUN target on bound UDP, got {bound_err:?}"
        );

        // Positive: target outside TUN subnet (loopback) succeeds on create_bound_udp_with_options_for_target.
        let safe_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let bound_ok = net.create_bound_udp_with_options_for_target(
            PlatformNetworkPurpose::FreedomUdp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            None,
            false,
            None,
            None,
            deadline,
            &cancel,
            Some(safe_ip),
        );
        assert!(bound_ok.is_ok(), "non-TUN target should bind cleanly: {bound_ok:?}");

        // Connected / shared QUIC UDP path (`prepare_connected_udp`) also rejects TUN self-loop targets.
        #[cfg(feature = "udp-relay")]
        {
            let conn_err = net
                .connect_udp_with_lease(
                    PlatformNetworkPurpose::FreedomUdp,
                    SocketAddr::new(tun_ip, 443),
                    None,
                    deadline,
                    &cancel,
                    None,
                )
                .unwrap_err();
            assert!(
                matches!(
                    conn_err,
                    PlatformNetworkError::PolicyDenied {
                        reason: PlatformPolicyError::Denied
                    }
                ),
                "expected PolicyDenied for TUN target on connected UDP, got {conn_err:?}"
            );

            let safe_peer = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let conn_ok = net.connect_udp_with_lease(
                PlatformNetworkPurpose::FreedomUdp,
                safe_peer.local_addr().unwrap(),
                None,
                deadline,
                &cancel,
                None,
            );
            assert!(
                conn_ok.is_ok(),
                "non-TUN target should connect cleanly: {conn_ok:?}"
            );
        }
    }
}
