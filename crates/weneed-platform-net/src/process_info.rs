// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::sync::Arc;

use weneed_config_adapter::{FindProcessMode, RoutingPlan};
pub use weneed_network_source::SocketProcessOwner;
use weneed_network_source::{SocketTransport, find_socket_process_owner};
use weneed_routing_core::{IngressContext, LiveRuleSet, Network};

mod host_environment;
pub use host_environment::{
    HostNetworkAttributesOverride, RuntimeHostNetworkEnvProvider,
    clear_host_network_attributes_override, current_host_network_attributes_override,
    ensure_shared_route_env_wired, set_host_network_attributes_override,
};

/// Dynamic process/package/OS-user lookup gate controlled by `route.findProcess`.
#[derive(Clone, Debug)]
pub struct ProcessLookupGate {
    mode: FindProcessMode,
    static_uses_process: bool,
    live_rule_sets: Arc<[Arc<LiveRuleSet>]>,
}

impl Default for ProcessLookupGate {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ProcessLookupGate {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            mode: FindProcessMode::Off,
            static_uses_process: false,
            live_rule_sets: Arc::from([]),
        }
    }

    #[must_use]
    pub fn from_routing(routing: Option<&RoutingPlan>) -> Self {
        let Some(routing) = routing else {
            return Self::disabled();
        };
        let mode = routing.find_process();
        let static_uses_process = routing.uses_static_process_predicate();
        let live_rule_sets: Arc<[Arc<LiveRuleSet>]> = Arc::from(routing.live_rule_sets());
        Self {
            mode,
            static_uses_process,
            live_rule_sets,
        }
    }

    #[must_use]
    pub fn should_collect(&self) -> bool {
        match self.mode {
            FindProcessMode::Off => false,
            FindProcessMode::Always => true,
            FindProcessMode::Auto => {
                self.static_uses_process
                    || self
                        .live_rule_sets
                        .iter()
                        .any(|live| live.uses_process_predicate())
            }
        }
    }

    #[must_use]
    pub fn lookup(
        &self,
        network: Network,
        source: Option<SocketAddr>,
        source_rewritten: bool,
    ) -> Option<SocketProcessOwner> {
        if !self.should_collect() {
            return None;
        }
        lookup_socket_owner(network, source, source_rewritten)
    }

    /// Use the accepted socket endpoint when the ingress identifies a physical peer.
    #[must_use]
    pub fn lookup_ingress(
        &self,
        network: Network,
        ingress: &IngressContext<'_>,
    ) -> Option<SocketProcessOwner> {
        if !self.should_collect() || ingress.source_rewritten {
            return None;
        }
        let peer = if cfg!(target_os = "freebsd") {
            client_socket_peer(network, ingress)
        } else {
            None
        };
        lookup_endpoint_owner(network, ingress.source?, peer)
    }
}

fn client_socket_peer(network: Network, ingress: &IngressContext<'_>) -> Option<SocketAddr> {
    use weneed_routing_core::InboundProtocol;

    // A proxy target, a virtual TUN destination and a stream carrying UDP are
    // not necessarily the peer of the local process's socket.
    match (network, ingress.inbound?.protocol()) {
        (Network::Tcp, InboundProtocol::Socks | InboundProtocol::Mixed | InboundProtocol::Http)
        | (_, InboundProtocol::Direct) => ingress
            .local_addr
            .filter(|addr| !addr.ip().to_canonical().is_unspecified() && addr.port() != 0),
        _ => None,
    }
}

#[must_use]
pub fn lookup_socket_owner(
    network: Network,
    source: Option<SocketAddr>,
    source_rewritten: bool,
) -> Option<SocketProcessOwner> {
    if source_rewritten {
        return None;
    }
    lookup_endpoint_owner(network, source?, None)
}

fn lookup_endpoint_owner(
    network: Network,
    source: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<SocketProcessOwner> {
    let transport = match network {
        Network::Tcp => SocketTransport::Tcp,
        Network::Udp => SocketTransport::Udp,
    };
    find_socket_process_owner(transport, source, peer)
}

pub fn enrich_ingress<'a>(ingress: &mut IngressContext<'a>, owner: Option<&'a SocketProcessOwner>) {
    if ingress.source_rewritten {
        ingress.process_name = None;
        ingress.process_path = None;
        ingress.package_name = None;
        ingress.os_user = None;
        ingress.os_uid = None;
        return;
    }
    let Some(owner) = owner else {
        return;
    };
    if ingress.process_name.is_none() {
        ingress.process_name = owner.process_name.as_deref();
    }
    if ingress.process_path.is_none() {
        ingress.process_path = owner.process_path.as_deref();
    }
    if ingress.package_name.is_none() {
        ingress.package_name = owner.package_name.as_deref();
    }
    if ingress.os_user.is_none() {
        ingress.os_user = owner.os_user.as_deref();
    }
    if ingress.os_uid.is_none() {
        ingress.os_uid = owner.os_uid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_lookup_uses_only_matching_physical_ingress_endpoints() {
        use weneed_routing_core::{InboundIdentity, InboundProtocol};
        let socks = InboundIdentity::new("proxy", InboundProtocol::Socks);
        let direct = InboundIdentity::new("local", InboundProtocol::Direct);
        let tun = InboundIdentity::new("virtual", InboundProtocol::Tun);
        let peer = SocketAddr::from(([127, 0, 0, 1], 1080));
        let mut ingress = IngressContext {
            source: Some(SocketAddr::from(([127, 0, 0, 1], 45000))),
            inbound: Some(&socks),
            local_addr: Some(peer),
            ..IngressContext::default()
        };
        assert_eq!(client_socket_peer(Network::Tcp, &ingress), Some(peer));
        assert_eq!(client_socket_peer(Network::Udp, &ingress), None);
        ingress.inbound = Some(&direct);
        assert_eq!(client_socket_peer(Network::Udp, &ingress), Some(peer));
        ingress.inbound = Some(&tun);
        assert_eq!(client_socket_peer(Network::Tcp, &ingress), None);
        ingress.inbound = Some(&socks);
        ingress.local_addr = Some(SocketAddr::from(([0; 4], 1080)));
        assert_eq!(client_socket_peer(Network::Tcp, &ingress), None);
        ingress.local_addr = Some(peer);
        ingress.source_rewritten = true;
        let gate = ProcessLookupGate {
            mode: FindProcessMode::Always,
            ..ProcessLookupGate::disabled()
        };
        assert_eq!(gate.lookup_ingress(Network::Tcp, &ingress), None);
    }
}
