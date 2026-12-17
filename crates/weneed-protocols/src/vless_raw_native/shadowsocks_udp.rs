// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Datagram outlets for Shadowsocks. Native sockets use the resolved
//! candidate list. Both UDP-over-stream formats use the same carrier path.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use weneed_config_adapter::ShadowsocksUdpEncoding;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};

use super::carrier::Purpose;
use super::exchange::Exchange;
use super::types::{
    NativeShadowsocksOutboundState, NativeShadowsocksUdpReady, PhysicalServer, RawEndpoint,
};
use crate::PlatformNetworkPurpose;
use crate::dial_detour_hooks::PlatformNetworkDetourExt;
use crate::vless_raw_body::RawBodyKind;
use crate::vless_raw_state::{RawSessionFacts, VlessRawFailureKind as Kind};

impl RawEndpoint {
    /// Opens a native Shadowsocks UDP session (native UDP socket or UDP-over-TCP carrier).
    ///
    /// # Errors
    /// Returns a [`crate::udp_hooks::UdpDispatchError`] if Shadowsocks UDP relay is disabled or dialing/setup fails.
    pub async fn open_shadowsocks_udp_session(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeShadowsocksUdpReady, crate::udp_hooks::UdpDispatchError> {
        self.open_shadowsocks_udp_session_with_mode(target, false, deadline, cancel, expected_scope)
            .await
    }

    /// Opens a Shadowsocks UDP session with optional multi-target Full-Cone `sing-UoTv2`
    /// (`isConnect = 0`) support.
    ///
    /// # Errors
    /// Returns a [`crate::udp_hooks::UdpDispatchError`] if Shadowsocks UDP relay is disabled or carrier setup fails.
    pub async fn open_shadowsocks_udp_session_with_mode(
        &self,
        target: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeShadowsocksUdpReady, crate::udp_hooks::UdpDispatchError> {
        use crate::udp_hooks::UdpDispatchError;
        let Some(ss) = self.shadowsocks_native() else {
            return Err(UdpDispatchError::Unsupported);
        };
        if !ss.plan.udp_relay() {
            return Err(UdpDispatchError::Unsupported);
        }
        let encoding = ss.plan.udp_encoding();
        if encoding == ShadowsocksUdpEncoding::Native {
            return self
                .open_shadowsocks_native_udp_session(ss, target, deadline, cancel, expected_scope)
                .await;
        }
        let multi_target = allow_multi_target && encoding == ShadowsocksUdpEncoding::SingUotV2;
        let exchange = Exchange::new(
            self,
            deadline,
            cancel,
            Arc::new(RawSessionFacts::new()),
            RawBodyKind::Plain,
        );
        let map_failure = |failure| {
            UdpDispatchError::from_carrier_failure(self.record_failure(&exchange.facts, failure))
        };
        let (io, opening) = self
            .open_carrier(
                Purpose::Relay,
                deadline,
                cancel,
                &exchange.facts,
                expected_scope,
            )
            .await
            .map_err(map_failure)?;
        #[cfg(feature = "transport-ws")]
        let maintenance = opening.maintenance();
        let (admission, progress) = opening.delegate();
        let lease = io.network_lease().cloned();
        #[cfg(feature = "transport-mkcp")]
        let mkcp_peer_close = io.mkcp_peer_close();
        let setup = async {
            #[cfg(feature = "transport-httpupgrade")]
            let mut io = io;
            #[cfg(feature = "transport-httpupgrade")]
            exchange.upgrade(&mut io).await.map_err(map_failure)?;
            crate::shadowsocks_outbound::open_uot_udp_pair_with_mode(
                io,
                admission,
                &ss.plan,
                target,
                multi_target,
                Arc::clone(&ss.response_bloom),
                self.ntp_clock.clone(),
                deadline,
                cancel,
                #[cfg(feature = "transport-ws")]
                maintenance,
            )
            .await
        };
        let (reader, writer) = progress.drive(setup).await.map_err(map_failure)??;
        Ok(NativeShadowsocksUdpReady {
            reader,
            writer,
            lease,
            #[cfg(feature = "transport-mkcp")]
            mkcp_peer_close,
        })
    }
    fn open_shadowsocks_direct_udp_candidates(
        &self,
        ss: &NativeShadowsocksOutboundState,
        candidates: &[SocketAddr],
        scope: Option<crate::ResolverScope>,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<NativeShadowsocksUdpReady, crate::udp_hooks::UdpDispatchError> {
        use std::collections::VecDeque;

        use crate::udp_hooks::UdpDispatchError;
        let ip_strategy = self
            .dial
            .platform
            .outbound_dial()
            .and_then(|c| c.ip_strategy);
        let ordered = crate::dial_failover::select_failover_socket_addrs_with_strategy(
            candidates,
            ip_strategy,
        );
        if ordered.is_empty() {
            return Err(UdpDispatchError::Io(std::io::ErrorKind::HostUnreachable));
        }
        let total = ordered.len();
        let mut last_err = None;
        for (idx, &server) in ordered.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::DeadlineExceeded,
                ));
            }
            let source = self.dial.source(server);
            match self.dial.platform.connect_udp_with_lease(
                PlatformNetworkPurpose::FreedomUdp,
                server,
                source,
                deadline,
                cancel,
                scope,
            ) {
                Ok(socket) => {
                    let remaining: VecDeque<(SocketAddr, Option<IpAddr>)> = ordered
                        .get(idx + 1..)
                        .unwrap_or_default()
                        .iter()
                        .copied()
                        .map(|cand| (cand, self.dial.source(cand)))
                        .collect();
                    let failover = (!remaining.is_empty()).then(|| {
                        crate::shadowsocks_outbound::ShadowsocksNativeUdpFailover {
                            platform: self.dial.platform.clone(),
                            remaining,
                            scope,
                            cancel: cancel.clone(),
                        }
                    });
                    let lease = Some(socket.lease().clone());
                    let (reader, writer) =
                        crate::shadowsocks_outbound::build_native_udp_pair_with_failover(
                            socket,
                            failover,
                            &ss.plan,
                            target.clone(),
                            Arc::clone(&ss.response_bloom),
                            self.ntp_clock.clone(),
                        )?;
                    return Ok(NativeShadowsocksUdpReady {
                        reader,
                        writer,
                        lease,
                        #[cfg(feature = "transport-mkcp")]
                        mkcp_peer_close: None,
                    });
                }
                Err(err) => {
                    if crate::dial_failover::is_local_unreachable_platform_error(&err)
                        && idx + 1 < total
                    {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(UdpDispatchError::Platform(err));
                }
            }
        }
        Err(last_err.map_or(
            UdpDispatchError::Io(std::io::ErrorKind::HostUnreachable),
            UdpDispatchError::Platform,
        ))
    }

    async fn open_shadowsocks_native_udp_session(
        &self,
        ss: &NativeShadowsocksOutboundState,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeShadowsocksUdpReady, crate::udp_hooks::UdpDispatchError> {
        use crate::udp_hooks::UdpDispatchError;
        if matches!(&self.dial.server, PhysicalServer::Unix(_)) {
            return Err(UdpDispatchError::Unsupported);
        }
        let resolved = crate::plain_tcp::resolve_server_target(
            &self.dial.server,
            &self.dial.platform,
            deadline,
            cancel,
            expected_scope,
        )
        .await
        .map_err(|error| match error.kind {
            Kind::Cancelled => UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled),
            Kind::Deadline => UdpDispatchError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
            Kind::Platform(err) => UdpDispatchError::Platform(err),
            _ => UdpDispatchError::Wire,
        })?;
        if let Some(detour) = self.dial.platform.detour_dialer() {
            return self
                .open_shadowsocks_detour_udp(&detour, ss, &resolved, target, deadline, cancel)
                .await;
        }
        let crate::server_resolution::ResolvedServerTarget::Socket {
            candidates, scope, ..
        } = resolved
        else {
            return Err(UdpDispatchError::Dispatch(
                crate::TcpDispatchError::RouteRejected,
            ));
        };
        self.open_shadowsocks_direct_udp_candidates(
            ss,
            &candidates,
            scope,
            target,
            deadline,
            cancel,
        )
    }

    async fn open_shadowsocks_detour_udp_candidates(
        &self,
        detour: &crate::dial_detour_hooks::DetourDialer,
        ss: &NativeShadowsocksOutboundState,
        candidates: &[SocketAddr],
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<NativeShadowsocksUdpReady, crate::udp_hooks::UdpDispatchError> {
        use std::collections::VecDeque;

        use crate::udp_hooks::UdpDispatchError;
        let ip_strategy = self
            .dial
            .platform
            .outbound_dial()
            .and_then(|c| c.ip_strategy);
        let ordered = crate::dial_failover::select_failover_socket_addrs_with_strategy(
            candidates,
            ip_strategy,
        );
        if ordered.is_empty() {
            return Err(UdpDispatchError::Io(std::io::ErrorKind::HostUnreachable));
        }
        let total = ordered.len();
        let mut last_err = None;
        for (idx, &addr) in ordered.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::DeadlineExceeded,
                ));
            }
            let udp_dest = Destination::new(
                weneed_routing_core::Network::Udp,
                Host::Ip(addr.ip().to_canonical()),
                addr.port(),
            );
            match detour.open_udp(udp_dest, deadline, cancel.clone()).await {
                Ok(open) => {
                    let Some(conn) = open.connection else {
                        return Err(UdpDispatchError::Dispatch(
                            crate::TcpDispatchError::RouteRejected,
                        ));
                    };
                    let remaining: VecDeque<SocketAddr> = ordered
                        .get(idx + 1..)
                        .unwrap_or_default()
                        .iter()
                        .copied()
                        .collect();
                    let failover = (!remaining.is_empty()).then(|| {
                        crate::shadowsocks_outbound::ShadowsocksDetourUdpFailover {
                            detour: detour.clone(),
                            remaining,
                            cancel: cancel.clone(),
                        }
                    });
                    let lease = conn.lease();
                    let (det_reader, det_writer) = conn.split();
                    let (reader, writer) =
                        crate::shadowsocks_outbound::build_detour_native_udp_pair_with_failover(
                            det_reader,
                            det_writer,
                            open.stream,
                            failover,
                            &ss.plan,
                            target.clone(),
                            Arc::clone(&ss.response_bloom),
                            self.ntp_clock.clone(),
                        )?;
                    return Ok(NativeShadowsocksUdpReady {
                        reader,
                        writer,
                        lease,
                        #[cfg(feature = "transport-mkcp")]
                        mkcp_peer_close: None,
                    });
                }
                Err(err) => {
                    if crate::dial_failover::is_local_unreachable_platform_error(&err)
                        && idx + 1 < total
                    {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(UdpDispatchError::Platform(err));
                }
            }
        }
        Err(last_err.map_or(
            UdpDispatchError::Io(std::io::ErrorKind::HostUnreachable),
            UdpDispatchError::Platform,
        ))
    }

    async fn open_shadowsocks_detour_udp(
        &self,
        detour: &crate::dial_detour_hooks::DetourDialer,
        ss: &NativeShadowsocksOutboundState,
        resolved: &crate::server_resolution::ResolvedServerTarget,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<NativeShadowsocksUdpReady, crate::udp_hooks::UdpDispatchError> {
        use crate::udp_hooks::UdpDispatchError;
        match resolved {
            crate::server_resolution::ResolvedServerTarget::DetourDomain {
                domain, port, ..
            } => {
                let udp_dest = Destination::new(
                    weneed_routing_core::Network::Udp,
                    Host::Domain(domain.clone()),
                    *port,
                );
                let open = detour
                    .open_udp(udp_dest, deadline, cancel.clone())
                    .await
                    .map_err(UdpDispatchError::Platform)?;
                let Some(conn) = open.connection else {
                    return Err(UdpDispatchError::Dispatch(
                        crate::TcpDispatchError::RouteRejected,
                    ));
                };
                let lease = conn.lease();
                let (det_reader, det_writer) = conn.split();
                let (reader, writer) = crate::shadowsocks_outbound::build_detour_native_udp_pair(
                    det_reader,
                    det_writer,
                    open.stream,
                    &ss.plan,
                    target.clone(),
                    Arc::clone(&ss.response_bloom),
                    self.ntp_clock.clone(),
                )?;
                Ok(NativeShadowsocksUdpReady {
                    reader,
                    writer,
                    lease,
                    #[cfg(feature = "transport-mkcp")]
                    mkcp_peer_close: None,
                })
            }
            crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. } => {
                self.open_shadowsocks_detour_udp_candidates(
                    detour, ss, candidates, target, deadline, cancel,
                )
                .await
            }
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/shadowsocks_udp_dial_failover_tests.rs"]
mod shadowsocks_native_udp_failover_tests;
