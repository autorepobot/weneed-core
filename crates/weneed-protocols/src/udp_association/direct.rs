// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{DirectDialSources, InboundAccessControl};
use weneed_platform_net::tun_subnets::ActiveTunSubnets;
use crate::udp_hooks::{UdpDispatcher, UdpDispatchError};
use crate::udp_hooks::direct_send::{DirectWrite, Submission};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, EgressDecision, EgressFilter, Host, Network};

use super::{
    AdaptiveDirectTable, AdaptiveSocketPool, BoundDirectSocket, DirectIncomingDatagram, MAX_FRAME,
    MAX_ISOLATION_SOCKETS_PER_FAMILY, sleep_bounded_delay, spawn_direct_reader_pump,
};
use crate::{PathLease, PlatformNetwork, PlatformNetworkError, TcpDispatchError};

type DirectSocketEntry = (Arc<tokio::net::UdpSocket>, Option<PathLease>);
type DirectSocketRegistry = Mutex<HashMap<u64, DirectSocketEntry>>;

pub struct DirectFullConeWriterState {
    pub dispatcher: Arc<dyn UdpDispatcher>,
    pub outbound_index: usize,
    pub dns: Option<weneed_dns::tun_dns::TunDns>,
    pub fallback_fake_ip: Option<Arc<weneed_dns::config_driven_dns::fake_ip::FakeIpRegistry>>,
    pub source: Option<SocketAddr>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub platform: PlatformNetwork,
    pub dial_sources: DirectDialSources,
    pub inbound_source: weneed_platform_net::platform_network::InboundSourceContext,
    pub route_network_selection: Option<Arc<weneed_routing_core::NetworkSelectionPlan>>,
    pub udp_noise: Option<tokio::sync::Mutex<weneed_platform_net::anti_dpi::UdpNoiseSender>>,
    pub active_tun_subnets: ActiveTunSubnets,
    pub netns: Option<Box<str>>,
    pub egress_filter: Option<Arc<EgressFilter>>,
    pub table: Arc<Mutex<AdaptiveDirectTable>>,
    pub sockets_by_id: DirectSocketRegistry,
    pub pool: tokio::sync::Mutex<AdaptiveSocketPool>,
    pub recv_tx: tokio::sync::mpsc::Sender<Result<DirectIncomingDatagram, io::ErrorKind>>,
    pub cancel: CancellationToken,
}

impl Drop for DirectFullConeWriterState {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl DirectFullConeWriterState {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if let Some(dns) = self.dns.as_ref() {
            dns.contains_fake_ip(ip)
        } else if let Some(reg) = self.fallback_fake_ip.as_ref() {
            reg.contains_fake_ip(ip)
        } else {
            false
        }
    }

    async fn resolve_fake_ip_target(
        &self,
        virtual_dst: SocketAddr,
        deadline: Instant,
    ) -> Result<(SocketAddr, Option<IpAddr>), UdpDispatchError> {
        let client_ip = self
            .source
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |s| s.ip().to_canonical());
        let (domain, scope, valid_until) = if let Some(dns) = self.dns.as_ref() {
            let Some(identity) = dns.identity(client_ip, virtual_dst.ip()) else {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
            };
            (identity.domain, Some(identity.scope), identity.valid_until)
        } else if let Some(reg) = self.fallback_fake_ip.as_ref() {
            match reg.lookup_ip(virtual_dst.ip(), Instant::now()) {
                weneed_dns::config_driven_dns::fake_ip::FakeIpReverseLookup::Mapped(domain) => {
                    (domain, None, deadline)
                }
                weneed_dns::config_driven_dns::fake_ip::FakeIpReverseLookup::UnmappedInFakeRange
                | weneed_dns::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp => {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
                }
            }
        } else {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
        };
        let resolve_deadline = deadline.min(valid_until);
        let logical = Destination::new(Network::Udp, Host::Domain(domain), virtual_dst.port());
        let targets = self
            .dispatcher
            .resolve_direct_targets(
                crate::udp_hooks::UdpDirectTargetsRequest {
                    outbound_index: self.outbound_index,
                    logical,
                    deadline: resolve_deadline,
                    scope,
                    source: self.source,
                    inbound: self.inbound.clone(),
                },
                &self.cancel,
            )
            .await?;
        let mut max_delay = Duration::ZERO;
        let mut nat64_invalid = false;
        let mut self_loop = false;
        let mut saw_denied = false;
        for target in targets {
            let addr = SocketAddr::new(
                target.address.ip().to_canonical(),
                target.address.port(),
            );
            if self.is_fake_ip(addr.ip()) {
                continue;
            }
            if self
                .active_tun_subnets
                .is_self_loop(self.netns.as_deref(), addr.ip())
            {
                self_loop = true;
                continue;
            }
            if let Some(filter) = self.egress_filter.as_ref() {
                let (dec, delay) =
                    InboundAccessControl::evaluate_egress_udp(filter, addr.ip(), addr.port());
                match dec {
                    EgressDecision::Allow => {}
                    EgressDecision::InvalidNat64Format => {
                        nat64_invalid = true;
                        continue;
                    }
                    EgressDecision::Denied => {
                        saw_denied = true;
                        max_delay = max_delay.max(delay);
                        continue;
                    }
                }
            }
            return Ok((addr, target.source));
        }
        if nat64_invalid {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::EgressNat64Format));
        }
        if self_loop && !saw_denied {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Connect {
                kind: io::ErrorKind::AddrNotAvailable.into(),
            }));
        }
        if saw_denied {
            sleep_bounded_delay(max_delay, Some(resolve_deadline), &self.cancel).await;
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
        }
        Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress))
    }

    async fn resolve_target_for_send(
        &self,
        virtual_dst: SocketAddr,
    ) -> Result<(SocketAddr, Option<IpAddr>), UdpDispatchError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        if self.is_fake_ip(virtual_dst.ip()) {
            return self.resolve_fake_ip_target(virtual_dst, deadline).await;
        }

        if self
            .active_tun_subnets
            .is_self_loop(self.netns.as_deref(), virtual_dst.ip())
        {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Connect {
                kind: io::ErrorKind::AddrNotAvailable.into(),
            }));
        }
        if let Some(filter) = self.egress_filter.as_ref() {
            let (dec, delay) = InboundAccessControl::evaluate_egress_udp(
                filter,
                virtual_dst.ip(),
                virtual_dst.port(),
            );
            match dec {
                EgressDecision::Allow => {}
                EgressDecision::InvalidNat64Format => {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::EgressNat64Format));
                }
                EgressDecision::Denied => {
                    sleep_bounded_delay(delay, None, &self.cancel).await;
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
                }
            }
        }
        Ok((virtual_dst, None))
    }

    async fn bind_socket(
        &self,
        socket_id: u64,
        real_remote: SocketAddr,
        resolved_bind_opt: Option<IpAddr>,
    ) -> Result<BoundDirectSocket, UdpDispatchError> {
        let permit = self
            .platform
            .reserve_outbound_socket()
            .map_err(UdpDispatchError::Platform)?;
        let bind_ip = self
            .dial_sources
            .for_address(real_remote.ip())
            .or(resolved_bind_opt)
            .unwrap_or_else(|| {
                if real_remote.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                }
            });
        let deadline = Instant::now() + Duration::from_secs(10);
        let udp_platform = self.platform.select_udp_outbound_platform(
            self.route_network_selection.as_deref(),
            real_remote.ip(),
        );
        let (std_sock, lease) =
            weneed_platform_net::platform_network::with_inbound_source_context(self.inbound_source, async {
                udp_platform.create_bound_udp_with_options_for_target(
                    crate::PlatformNetworkPurpose::FreedomUdp,
                    SocketAddr::new(bind_ip, 0),
                    real_remote.is_ipv6().then_some(true),
                    false,
                    None,
                    None,
                    deadline,
                    &self.cancel,
                    Some(real_remote.ip()),
                )
            })
            .await
            .map_err(UdpDispatchError::Platform)?;
        std_sock.set_nonblocking(true)?;
        let tokio_sock = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
        let reader_task = spawn_direct_reader_pump(
            socket_id,
            Arc::clone(&tokio_sock),
            lease.clone(),
            self.platform.network_authority().clone(),
            self.recv_tx.clone(),
            self.cancel.clone(),
        );
        Ok(BoundDirectSocket {
            id: socket_id,
            socket: tokio_sock,
            lease,
            _permit: permit,
            reader_task,
        })
    }

    fn choose_socket(
        &self,
        primary: &BoundDirectSocket,
        isolation: &[BoundDirectSocket],
        remote: SocketAddr,
        virtual_dst: SocketAddr,
    ) -> Option<(u64, DirectSocketEntry)> {
        let table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        std::iter::once(primary).chain(isolation.iter()).find(|slot| {
            table.reverse.get(&(slot.id, remote)).is_none_or(|&previous| previous == virtual_dst)
        }).map(|slot| (slot.id, (Arc::clone(&slot.socket), slot.lease.clone())))
    }

    fn cached(&self, destination: SocketAddr) -> Option<(u64, DirectSocketEntry, SocketAddr)> {
        let (id, remote) = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            .flows.get(&destination).copied()?;
        let handle = self.sockets_by_id.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id).cloned()?;
        Some((id, handle, remote))
    }

    async fn select_socket(
        &self, virtual_dst: SocketAddr,
    ) -> Result<(u64, DirectSocketEntry, SocketAddr), UdpDispatchError> {
        if let Some(current) = self.cached(virtual_dst) {
            return Ok(current);
        }
        let (real_remote, resolved_bind_opt) = self.resolve_target_for_send(virtual_dst).await?;
        let mut pool = self.pool.lock().await;
        if let Some(current) = self.cached(virtual_dst) {
            return Ok(current);
        }
        if self.cancel.is_cancelled() {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
        }
        let pool_ref = &mut *pool;
        let (primary_slot, iso_list, next_id) = if real_remote.is_ipv6() {
            (
                &mut pool_ref.v6_primary,
                &mut pool_ref.v6_isolated,
                &mut pool_ref.next_id,
            )
        } else {
            (
                &mut pool_ref.v4_primary,
                &mut pool_ref.v4_isolated,
                &mut pool_ref.next_id,
            )
        };
        let primary = if let Some(existing) = primary_slot.as_ref() {
            existing
        } else {
            let primary_id = *next_id;
            *next_id = next_id.saturating_add(1);
            let bound = self
                .bind_socket(primary_id, real_remote, resolved_bind_opt)
                .await?;
            self.sockets_by_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(bound.id, (Arc::clone(&bound.socket), bound.lease.clone()));
            primary_slot.insert(bound)
        };
        if let Some((id, socket)) = self.choose_socket(primary, iso_list, real_remote, virtual_dst) {
            return Ok((id, socket, real_remote));
        }
        if iso_list.len() >= MAX_ISOLATION_SOCKETS_PER_FAMILY {
            return Err(UdpDispatchError::Platform(
                PlatformNetworkError::OutboundSocketLimit,
            ));
        }
        let iso_id = *next_id;
        *next_id = next_id.saturating_add(1);
        let bound = self
            .bind_socket(iso_id, real_remote, resolved_bind_opt)
            .await?;
        let sock = Arc::clone(&bound.socket);
        let lease = bound.lease.clone();
        self.sockets_by_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(bound.id, (Arc::clone(&sock), lease.clone()));
        iso_list.push(bound);
        Ok((iso_id, (sock, lease), real_remote))
    }

    /// Sends a UDP payload to `dst` through the adaptive direct socket pool.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if payload exceeds `MAX_FRAME`, resolution/filtering rejects `dst`,
    /// socket binding/admission fails, or the underlying UDP send fails.
    pub async fn send_to(
        &self,
        payload: &[u8],
        dst: SocketAddr,
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_FRAME {
            return Err(UdpDispatchError::Wire);
        }
        let virtual_dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
        for _ in 0..=MAX_ISOLATION_SOCKETS_PER_FAMILY + 1 {
            let (id, (socket, lease), remote) = self.select_socket(virtual_dst).await?;
            let binding = (id, remote);
            let write = DirectWrite {
                socket: &socket,
                remote,
                lease: lease.as_ref().map(|lease| (self.platform.network_authority(), lease)),
                stop: &self.cancel,
            };
            let mut noise = match &self.udp_noise {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            if let Some(sender) = noise.as_mut() {
                write.check_path()?;
                sender.send_noise_if_needed(remote.ip(), |packet| {
                    let sock = Arc::clone(&socket);
                    async move { sock.send_to(&packet, remote).await.map(|_| ()) }
                }).await?;
            }
            let status = write.commit(payload, &self.table, |table| {
                table.flows.get(&virtual_dst).is_none_or(|&existing| existing == binding)
                    && table.reverse.get(&binding).is_none_or(|&previous| previous == virtual_dst)
            }, |table| {
                if let std::collections::hash_map::Entry::Vacant(flow) = table.flows.entry(virtual_dst) {
                    flow.insert(binding);
                    table.reverse.insert(binding, virtual_dst);
                    table.allowed.insert(binding);
                }
            }).await?;
            if status == Submission::Written {
                if let Some(sender) = noise.as_mut() {
                    sender.record_app_activity();
                }
                return Ok(());
            }
        }
        Err(UdpDispatchError::Io(io::ErrorKind::WouldBlock))
    }

    /// Cancels reader pumps and releases all pooled direct UDP sockets.
    ///
    /// # Errors
    ///
    /// Currently infallible; returns `Ok(())` once all reader tasks have been aborted and joined.
    pub async fn close(&self) -> Result<(), UdpDispatchError> {
        self.cancel.cancel();
        let drained: Vec<BoundDirectSocket> = {
            let mut pool = self.pool.lock().await;
            let mut all = Vec::new();
            if let Some(s) = pool.v4_primary.take() {
                all.push(s);
            }
            if let Some(s) = pool.v6_primary.take() {
                all.push(s);
            }
            all.append(&mut pool.v4_isolated);
            all.append(&mut pool.v6_isolated);
            all
        };
        self.sockets_by_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        for mut bound in drained {
            bound.reader_task.abort();
            let _ = (&mut bound.reader_task).await;
        }
        Ok(())
    }
}
