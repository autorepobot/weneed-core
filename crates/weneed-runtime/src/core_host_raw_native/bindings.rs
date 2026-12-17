// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Literal sockets, deferred host selection and the physical bind inventory.

use crate::native_socks_frontend::PreparedRawInbound;
#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;
use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use weneed_config_adapter::{
    CoreConfigPlan, InboundAccessControl, InboundProtocolPlan, InboundSocketOptions,
};
use weneed_protocols::inbound::BoundDatagram;
use weneed_routing_core::Network;

pub(super) struct RawInboundTarget {
    pub(super) spec: PreparedRawInbound,
    pub(super) bind_addr: SocketAddr,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_transparent: bool,
}

pub(super) struct RawUdpTarget {
    pub(super) index: usize,
    pub(super) bind_addr: SocketAddr,
    pub(super) access_control: Option<Arc<InboundAccessControl>>,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_tproxy: bool,
}

pub(super) struct PendingHostSelectionGroup {
    pub(super) slot_index: usize,
    pub(super) plan: weneed_config_adapter::InboundHostSelectionPlan,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
}

#[derive(Default)]
pub(super) struct ListenerTargets {
    pub tcp: Vec<RawInboundTarget>,
    pub udp: Vec<RawUdpTarget>,
    pub deferred: Vec<PendingHostSelectionGroup>,
}

pub(super) struct BoundListeners {
    pub targets: Vec<RawInboundTarget>,
    pub tcp: Vec<TcpListener>,
    pub udp: BTreeMap<usize, Vec<BoundDatagram>>,
    pub ready: super::listeners::ReadyPayload,
}

impl ListenerTargets {
    // The reported address sequence is observable. Only these existing
    // families use a distinct order. Dispatch always uses the slot index.
    pub fn order_udp(&mut self, config: &CoreConfigPlan) {
        self.udp.sort_by_key(|socket| {
            let slot = socket.index;
            match config
                .inbounds()
                .get(slot)
                .map(weneed_config_adapter::InboundHandlerPlan::protocol)
            {
                Some(InboundProtocolPlan::Hysteria2(_)) => (1, slot),
                Some(InboundProtocolPlan::Tuic(_)) => (2, slot),
                Some(InboundProtocolPlan::Trojan(_)) => (3, 0),
                Some(InboundProtocolPlan::Shadowsocks(_)) => (4, 0),
                _ => (0, 0),
            }
        });
    }

    pub fn addresses(&self) -> Box<[SocketAddr]> {
        self.tcp
            .iter()
            .map(|e| e.bind_addr)
            .chain(self.udp.iter().map(|e| e.bind_addr))
            .collect()
    }

    pub fn reload_inventory(&self) -> crate::core_host::ReloadBindInventory {
        let mut inventory = crate::core_host::ReloadBindInventory::default();
        for entry in &self.tcp {
            if !inventory.tcp_stoppable.contains(&entry.bind_addr) {
                inventory.tcp_stoppable.push(entry.bind_addr);
            }
        }
        for entry in &self.udp {
            if !inventory.udp_shared_fd.contains(&entry.bind_addr) {
                inventory.udp_shared_fd.push(entry.bind_addr);
            }
        }
        for group in &self.deferred {
            let wants_tcp = group
                .plan
                .networks
                .contains(&weneed_routing_core::Network::Tcp);
            let wants_udp = group
                .plan
                .networks
                .contains(&weneed_routing_core::Network::Udp);
            for range in &*group.plan.ports {
                let bounds = (range.from(), range.to());
                if wants_tcp && !inventory.tcp_stoppable_port_ranges.contains(&bounds) {
                    inventory.tcp_stoppable_port_ranges.push(bounds);
                }
                if wants_udp && !inventory.udp_shared_port_ranges.contains(&bounds) {
                    inventory.udp_shared_port_ranges.push(bounds);
                }
            }
        }
        inventory
    }

    pub fn expand(&mut self, config: &CoreConfigPlan) -> io::Result<()> {
        if self.deferred.is_empty() {
            return Ok(());
        }
        for hs_group in std::mem::take(&mut self.deferred) {
            let index = hs_group.slot_index;
            let handler = config
                .inbounds()
                .get(index)
                .ok_or_else(|| io::Error::other("host selection inbound index out of bounds"))?;
            let expanded = {
                #[cfg(target_os = "linux")]
                {
                    match hs_group.netns.as_ref() {
                        Some(ns) => ns.run(|| {
                            crate::listener_socket::expand_host_selection_addrs(&hs_group.plan)
                        })?,
                        None => {
                            crate::listener_socket::expand_host_selection_addrs(&hs_group.plan)?
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    crate::listener_socket::expand_host_selection_addrs(&hs_group.plan)?
                }
            };
            for (network, addr, acl, opts) in expanded {
                match network {
                    Network::Tcp => {
                        if !handler.has_ip_tcp_listener() {
                            return Err(io::Error::other("unexpected TCP host selection"));
                        }
                        if self
                            .tcp
                            .iter()
                            .any(|prev| collides(&prev.options, prev.bind_addr, &opts, addr))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!(
                                    "duplicate TCP listener address from hostSelection: {addr}"
                                ),
                            ));
                        }
                        self.tcp.push(RawInboundTarget {
                            spec: PreparedRawInbound {
                                index,
                                access_control: acl,
                                socket_options: opts.clone(),
                            },
                            bind_addr: addr,
                            options: opts,
                            #[cfg(target_os = "linux")]
                            netns: hs_group.netns.clone(),
                            #[cfg(any(target_os = "linux", target_os = "android"))]
                            is_transparent: matches!(
                                handler.protocol(),
                                InboundProtocolPlan::Redirect(_) | InboundProtocolPlan::Tproxy(_)
                            ),
                        });
                    }
                    Network::Udp => {
                        if !handler.has_udp_listener() {
                            return Err(io::Error::other("unexpected UDP host selection"));
                        }
                        if self
                            .udp
                            .iter()
                            .any(|prev| collides(&prev.options, prev.bind_addr, &opts, addr))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!(
                                    "duplicate UDP listener address from hostSelection: {addr}"
                                ),
                            ));
                        }
                        self.udp.push(RawUdpTarget {
                            index,
                            bind_addr: addr,
                            access_control: acl,
                            options: opts,
                            #[cfg(target_os = "linux")]
                            netns: hs_group.netns.clone(),
                            #[cfg(any(target_os = "linux", target_os = "android"))]
                            is_tproxy: matches!(handler.protocol(), InboundProtocolPlan::Tproxy(_)),
                        });
                    }
                }
            }
        }
        self.order_udp(config);
        Ok(())
    }

    pub fn bind(
        mut self,
        log: &crate::LogRuntime,
        counters: &Arc<crate::tcp_dispatcher::DispatcherCounters>,
        endpoints: &[Arc<crate::wireguard::WireguardEndpointRuntime>],
    ) -> io::Result<BoundListeners> {
        if !self.deferred.is_empty() {
            return Err(io::Error::other("unresolved host selection"));
        }
        let mut tcp = Vec::with_capacity(self.tcp.len());
        let mut tcp_addrs = Vec::with_capacity(self.tcp.len());
        for entry in &mut self.tcp {
            let socket = bind_raw_tcp_listener(entry, Some(log))?;
            entry.bind_addr = socket.local_addr()?;
            tcp_addrs.push(entry.bind_addr);
            tcp.push(socket);
        }
        let mut udp = BTreeMap::<usize, Vec<BoundDatagram>>::new();
        let mut udp_addrs = Vec::with_capacity(self.udp.len());
        for entry in self.udp {
            let socket = bind_raw_udp_listener(&entry, Some(log))?;
            socket.set_nonblocking(true)?;
            let local_addr = socket.local_addr()?;
            udp_addrs.push(local_addr);
            udp.entry(entry.index).or_default().push(BoundDatagram {
                socket,
                local_addr,
                access_control: entry.access_control,
            });
        }
        for endpoint in endpoints {
            udp_addrs.extend(endpoint.bind_listeners()?);
        }
        let local_addrs = tcp_addrs.iter().chain(udp_addrs.iter()).copied().collect();
        Ok(BoundListeners {
            targets: self.tcp,
            tcp,
            udp,
            ready: super::listeners::ReadyPayload {
                counters: Arc::clone(counters),
                local_addrs,
                tcp_addrs: tcp_addrs.into_boxed_slice(),
                udp_addrs: udp_addrs.into_boxed_slice(),
            },
        })
    }
}

pub(super) fn collides(
    current: &InboundSocketOptions,
    current_addr: SocketAddr,
    next: &InboundSocketOptions,
    next_addr: SocketAddr,
) -> bool {
    if current.netns != next.netns || current_addr.port() != next_addr.port() {
        return false;
    }
    let dual_wildcard = |options: &InboundSocketOptions, addr: SocketAddr| {
        options.dual_stack.unwrap_or(false)
            && addr.ip() == std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    };
    current_addr == next_addr
        || (dual_wildcard(current, current_addr) && next_addr.is_ipv4())
        || (dual_wildcard(next, next_addr) && current_addr.is_ipv4())
}

pub(super) fn bind_raw_tcp_listener(
    entry: &RawInboundTarget,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<TcpListener> {
    let is_transparent = {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            entry.is_transparent
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            false
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(ns) = entry.netns.as_ref() {
        return ns.run(|| {
            crate::listener_socket::bind_configured_tcp_listener(
                entry.bind_addr,
                &entry.options,
                is_transparent,
                128,
                log_runtime,
            )
        });
    }
    crate::listener_socket::bind_configured_tcp_listener(
        entry.bind_addr,
        &entry.options,
        is_transparent,
        128,
        log_runtime,
    )
}

fn bind_udp_socket_with_options(
    bind_addr: SocketAddr,
    options: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns: Option<&Arc<raw_outbound::LinuxNetnsHandle>>,
    is_tproxy: bool,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    #[cfg(target_os = "linux")]
    if let Some(ns) = netns {
        return ns.run(|| {
            crate::listener_socket::bind_configured_udp_listener(
                bind_addr,
                options,
                is_tproxy,
                log_runtime,
            )
        });
    }
    crate::listener_socket::bind_configured_udp_listener(bind_addr, options, is_tproxy, log_runtime)
}

fn bind_raw_udp_listener(
    entry: &RawUdpTarget,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    let is_tproxy = {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            entry.is_tproxy
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            false
        }
    };
    bind_udp_socket_with_options(
        entry.bind_addr,
        &entry.options,
        #[cfg(target_os = "linux")]
        entry.netns.as_ref(),
        is_tproxy,
        log_runtime,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn options(ns: Option<&str>, dual: bool) -> InboundSocketOptions {
        InboundSocketOptions {
            netns: ns.map(Box::from),
            dual_stack: Some(dual),
            ..Default::default()
        }
    }

    #[test]
    fn collisions_are_independent_of_protocol_and_honor_namespace_and_dual_stack() {
        let a = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
        let b = SocketAddr::from(([192, 0, 2, 1], 4433));
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 4433));
        let other_port = SocketAddr::from((Ipv4Addr::LOCALHOST, 4434));
        let normal = options(None, false);
        let dual = options(None, true);
        let other = options(Some("other"), true);
        assert!(collides(&normal, a, &normal, a));
        assert!(collides(&dual, v6, &normal, b));
        assert!(collides(&normal, b, &dual, v6));
        assert!(!collides(&normal, v6, &normal, b));
        assert!(!collides(&normal, a, &other, a));
        assert!(!collides(&dual, v6, &other, a));
        assert!(!collides(&normal, a, &normal, other_port));
        assert!(!collides(&normal, a, &normal, b));
    }
}
