// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{DirectDialSources, InboundAccessControl};
use weneed_platform_net::tun_subnets::ActiveTunSubnets;
use weneed_platform_net::platform_network::UdpEgressBinding;
use crate::udp_hooks::{UdpDispatcher, UdpDispatchError};
use crate::udp_hooks::direct_send::{DirectWrite, Mapping, Submission, can_share_path};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, EgressDecision, EgressFilter, Host, Network};

use super::{
    AdaptiveDirectTable, AdaptiveSocketPool, BoundDirectSocket, DirectIncomingDatagram, MAX_FRAME,
    DirectSocket, MAX_ISOLATION_SOCKETS_PER_FAMILY, sleep_bounded_delay,
};
use crate::{PathLease, PlatformNetwork, PlatformNetworkError, TcpDispatchError};

use super::physical::DirectSocketEntry;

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
    ) -> Result<(SocketAddr, UdpEgressBinding), UdpDispatchError> {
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
        let mut selector = self.platform.udp_egress_selector(self.route_network_selection.as_deref());
        let mut rejected = None;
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
            let source = self.dial_sources.for_address(addr.ip()).or(target.source);
            match selector.select(addr.ip(), source) {
                Ok(binding) => return Ok((addr, binding)),
                Err(error) => rejected = Some(error),
            }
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
        Err(rejected.map_or(
            UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress),
            UdpDispatchError::Platform,
        ))
    }

    async fn resolve_target_for_send(
        &self,
        virtual_dst: SocketAddr,
    ) -> Result<(SocketAddr, UdpEgressBinding), UdpDispatchError> {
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
        let ip = virtual_dst.ip();
        let binding = self.platform.udp_egress_selector(self.route_network_selection.as_deref())
            .select(ip, self.dial_sources.for_address(ip))
            .map_err(UdpDispatchError::Platform)?;
        Ok((virtual_dst, binding))
    }

    async fn bind_socket(
        &self,
        socket_id: u64,
        real_remote: SocketAddr,
        binding: UdpEgressBinding,
        deadline: Instant,
    ) -> Result<BoundDirectSocket, UdpDispatchError> {
        let permit = self
            .platform
            .reserve_outbound_socket()
            .map_err(UdpDispatchError::Platform)?;
        let bind_ip = binding.source()
            .unwrap_or_else(|| {
                if real_remote.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                }
            });
        let udp_platform = binding.platform(&self.platform);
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
        let socket = tokio::net::UdpSocket::from_std(std_sock)?;
        Ok(BoundDirectSocket::register(
            socket_id,
            binding,
            DirectSocket::new(socket, lease, permit),
            &self.table,
            self.platform.network_authority().clone(),
            self.recv_tx.clone(),
            self.cancel.clone(),
        ))
    }

    fn choose_socket(
        &self,
        primary: Option<&BoundDirectSocket>,
        isolation: &[BoundDirectSocket],
        remote: SocketAddr,
        virtual_dst: SocketAddr,
        binding: &UdpEgressBinding,
    ) -> Option<(u64, DirectSocketEntry)> {
        let table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        primary.into_iter().chain(isolation.iter()).find_map(|slot| {
            let handle = table.senders.get(&slot.id)?;
            (handle.binding == *binding
                && table.reverse.get(&(slot.id, remote)).is_none_or(|&previous| previous == virtual_dst)
                && can_share_path(Some(self.platform.network_authority()), handle.socket.lease.as_ref()))
                .then(|| (slot.id, Arc::clone(handle)))
        })
    }

    // The caller holds the async pool lock. A live but unselected socket
    // remains usable for its established flows. An unpublished write still
    // owns its handle until it commits or is dropped.
    fn retire_if_unused(&self, slot: &BoundDirectSocket) -> bool {
        let mut table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = table.senders.get(&slot.id) {
            if Arc::strong_count(entry) != 1
                || (!entry.socket.lease.as_ref().is_some_and(PathLease::is_revoked)
                    && table.allowed.iter().any(|&(id, _)| id == slot.id))
            {
                return false;
            }
        } else if slot.in_use() {
            return false;
        }
        let retired = table.withdraw(slot.id);
        drop(table);
        drop(retired);
        true
    }

    // No table guard is held during the join. An abort request alone does
    // not release a permit still owned by the reader's physical socket.
    async fn finish_retired(
        &self,
        mut retired: Vec<BoundDirectSocket>,
        deadline: Instant,
    ) -> Result<(), UdpDispatchError> {
        for socket in &retired {
            socket.reader_task.abort();
        }
        for socket in &mut retired {
            let result = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
                result = tokio::time::timeout_at(deadline.into(), &mut socket.reader_task) =>
                    result.map_err(|_| UdpDispatchError::Platform(PlatformNetworkError::DeadlineExceeded))?,
            };
            if result.is_err_and(|error| !error.is_cancelled()) {
                return Err(UdpDispatchError::Io(io::ErrorKind::Other));
            }
        }
        Ok(())
    }

    fn cached(
        &self,
        destination: SocketAddr,
    ) -> Result<Option<(u64, DirectSocketEntry, SocketAddr)>, UdpDispatchError> {
        let table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(&(id, peer)) = table.flows.get(&destination) else {
            return Ok(None);
        };
        let handle = table.senders.get(&id)
            .ok_or(UdpDispatchError::Platform(PlatformNetworkError::Cancelled))?;
        Ok(Some((id, Arc::clone(handle), peer)))
    }

    async fn select_socket(
        &self, virtual_dst: SocketAddr, selected: Option<(SocketAddr, &UdpEgressBinding)>,
    ) -> Result<(u64, DirectSocketEntry, SocketAddr), UdpDispatchError> {
        if let Some(current) = self.cached(virtual_dst)? {
            return Ok(current);
        }
        let (real_remote, binding) = match selected {
            Some((remote, binding)) => (remote, binding.clone()),
            None => self.resolve_target_for_send(virtual_dst).await?,
        };
        let mut pool = self.pool.lock().await;
        if let Some(current) = self.cached(virtual_dst)? {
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
        if let Some((id, socket)) = self.choose_socket(
            primary_slot.as_ref(), iso_list, real_remote, virtual_dst, &binding,
        ) {
            return Ok((id, socket, real_remote));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut retired = Vec::new();
        if let Some(old) = primary_slot.take_if(|slot| self.retire_if_unused(slot)) {
            retired.push(old);
        }
        retired.extend(iso_list.extract_if(.., |slot| self.retire_if_unused(slot)));
        if !retired.is_empty() {
            self.finish_retired(retired, deadline).await?;
        }
        if primary_slot.is_some() && iso_list.len() >= MAX_ISOLATION_SOCKETS_PER_FAMILY {
            return Err(UdpDispatchError::Platform(
                PlatformNetworkError::OutboundSocketLimit,
            ));
        }
        let id = *next_id;
        *next_id = id.checked_add(1)
            .ok_or(UdpDispatchError::Platform(PlatformNetworkError::OutboundSocketLimit))?;
        let bound = self.bind_socket(id, real_remote, binding, deadline).await?;
        let handle = bound.handle()
            .ok_or(UdpDispatchError::Platform(PlatformNetworkError::Cancelled))?;
        if primary_slot.is_some() {
            iso_list.push(bound);
        } else {
            *primary_slot = Some(bound);
        }
        Ok((id, handle, real_remote))
    }

    // A packet for a withdrawn mapping must not terminate another live
    // path. A stopped association or the loss of its last socket remains
    // a session error.
    fn withdrawn_with_sibling(&self, virtual_dst: SocketAddr) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(&(id, _)) = table.flows.get(&virtual_dst) else {
            return false;
        };
        let live = |slot: &u64| {
            table.senders.get(slot).is_some_and(|sender| {
                !sender.socket.lease.as_ref().is_some_and(PathLease::is_revoked)
            })
        };
        !live(&id) && table.allowed.iter().any(|(other, _)| *other != id && live(other))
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
        self.send_selected(payload, dst, None).await
    }

    pub(super) async fn send_selected(
        &self,
        payload: &[u8],
        dst: SocketAddr,
        selected: Option<(SocketAddr, &UdpEgressBinding)>,
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_FRAME {
            return Err(UdpDispatchError::Wire);
        }
        let virtual_dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
        match self.send_mapped(payload, virtual_dst, selected).await {
            Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled))
                if self.withdrawn_with_sibling(virtual_dst) =>
            {
                Err(UdpDispatchError::MappingWithdrawn)
            }
            result => result,
        }
    }

    async fn send_mapped(
        &self,
        payload: &[u8],
        virtual_dst: SocketAddr,
        selected: Option<(SocketAddr, &UdpEgressBinding)>,
    ) -> Result<(), UdpDispatchError> {
        for _ in 0..=MAX_ISOLATION_SOCKETS_PER_FAMILY + 1 {
            let (id, handle, remote) = self.select_socket(virtual_dst, selected).await?;
            let socket = &handle.socket.io;
            let lease = &handle.socket.lease;
            let binding = (id, remote);
            let write = DirectWrite {
                socket,
                remote,
                authority: Some(self.platform.network_authority()),
                lease: lease.as_ref(),
                group: None,
                stop: &self.cancel,
            };
            let mut noise = match &self.udp_noise {
                Some(lock) => Some(write.wait(lock.lock()).await?),
                None => None,
            };
            if let Some(sender) = noise.as_mut() {
                let established = self.cached(virtual_dst)?.is_some_and(|(current, _, peer)| (current, peer) == binding);
                let prefix = &write;
                write.wait(sender.send_noise_if_needed(remote.ip(), |packet| {
                    async move { prefix.send_prefix(&packet, established).await }
                })).await??;
            }
            let status = write.commit(payload, &self.table, |table| {
                if !table.senders.contains_key(&id) {
                    return Mapping::Conflict;
                }
                match table.flows.get(&virtual_dst) {
                    Some(existing) if *existing == binding => Mapping::Existing,
                    None if !table.reverse.contains_key(&binding) => Mapping::New,
                    _ => Mapping::Conflict,
                }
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
    /// Returns a dispatch error if a reader failed to join.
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
        let handles = {
            let mut table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            table.flows.clear();
            table.allowed.clear();
            table.reverse.clear();
            std::mem::take(&mut table.senders)
        };
        drop(handles);
        let mut failed = false;
        for mut bound in drained {
            bound.reader_task.abort();
            if let Err(error) = (&mut bound.reader_task).await {
                failed |= !error.is_cancelled();
            }
        }
        if failed { Err(UdpDispatchError::Io(io::ErrorKind::Other)) } else { Ok(()) }
    }
}
