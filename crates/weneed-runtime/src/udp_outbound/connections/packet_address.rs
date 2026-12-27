// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolution is speculative. Only an accepted packet can affect the
//! source identity of replies on an existing association.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use weneed_protocols::udp_hooks::UdpDispatchError;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, Host, Network};
use crate::server_resolution::ServerResolutionBackend;
use crate::TcpDispatchError;

#[derive(Default)]
pub(crate) struct PacketAddrDomainNatTable {
    forward: HashMap<(Box<str>, u16), SocketAddr>,
    reverse: HashMap<SocketAddr, Option<Destination>>,
}

impl PacketAddrDomainNatTable {
    pub(crate) fn cache_domain(&mut self, domain: &DomainName, port: u16, resolved: SocketAddr) {
        let resolved = SocketAddr::new(resolved.ip().to_canonical(), resolved.port());
        let lower: Box<str> = domain
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into_boxed_str();
        self.forward.insert((lower, port), resolved);
    }

    fn published(&mut self, target: &Destination, resolved: SocketAddr) {
        let address = SocketAddr::new(resolved.ip().to_canonical(), resolved.port());
        let Host::Domain(domain) = target.host() else {
            // Once a literal and a name share an address, reporting the
            // literal is the only unambiguous choice in either order.
            self.reverse.insert(address, None);
            return;
        };
        self.reverse.entry(address)
            .and_modify(|old| {
                if let Some(prior) = old
                    && !matches!(prior.host(), Host::Domain(name) if
                        name.as_str().trim_end_matches('.').eq_ignore_ascii_case(domain.as_str().trim_end_matches('.')))
                {
                    *old = None;
                }
            })
            .or_insert_with(|| Some(target.clone()));
    }

    pub(crate) fn lookup_forward(&self, domain: &DomainName, port: u16) -> Option<SocketAddr> {
        let lower = domain
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into_boxed_str();
        self.forward.get(&(lower, port)).copied()
    }

    pub(crate) fn resolve_reply(&self, src: SocketAddr) -> Destination {
        let canon = SocketAddr::new(src.ip().to_canonical(), src.port());
        if let Some(Some(dest)) = self.reverse.get(&canon) {
            return dest.clone();
        }
        Destination::new(Network::Udp, Host::Ip(canon.ip()), canon.port())
    }
}

#[derive(Clone)]
pub(crate) struct PacketAddrResolver {
    backend: Option<ServerResolutionBackend>,
    scope: Option<crate::ResolverScope>,
    cancel: CancellationToken,
    nat: Arc<Mutex<PacketAddrDomainNatTable>>,
}

impl PacketAddrResolver {
    pub(crate) fn new(
        backend: Option<ServerResolutionBackend>,
        scope: Option<crate::ResolverScope>,
        cancel: CancellationToken,
        initial_logical: &Destination,
        initial_addr: SocketAddr,
    ) -> Self {
        let mut table = PacketAddrDomainNatTable::default();
        if let Host::Domain(domain) = initial_logical.host() {
            table.cache_domain(domain, initial_logical.port(), initial_addr);
        }
        Self {
            backend,
            scope,
            cancel,
            nat: Arc::new(Mutex::new(table)),
        }
    }

    pub(crate) fn nat(&self) -> Arc<Mutex<PacketAddrDomainNatTable>> {
        Arc::clone(&self.nat)
    }

    pub(super) fn published(&self, target: &Destination, resolved: SocketAddr) {
        self.nat.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            .published(target, resolved);
    }

    pub(crate) async fn resolve_target(&self, target: &Destination) -> Result<SocketAddr, UdpDispatchError> {
        match target.host() {
            Host::Ip(ip) => Ok(SocketAddr::new(ip.to_canonical(), target.port())),
            Host::Domain(domain) => {
                if let Some(cached) = self
                    .nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .lookup_forward(domain, target.port())
                {
                    return Ok(cached);
                }
                let Some(backend) = self.backend.clone() else {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsFailure));
                };
                let domain_owned = domain.clone();
                let scope = self.scope;
                let cancel = self.cancel.clone();
                let fake_ip = backend.fake_ip_registry();
                let deadline = Instant::now() + Duration::from_secs(10);
                let ips = tokio::task::spawn_blocking(move || {
                    backend.lookup_with_context_scoped(
                        &domain_owned,
                        weneed_routing_core::ResolveQuery::BOTH,
                        deadline,
                        &cancel,
                        scope,
                    )
                })
                .await
                .map_err(|_| UdpDispatchError::Dispatch(TcpDispatchError::DnsFailure))?
                .map_err(|err| match err {
                    weneed_routing_core::ResolveError::Cancelled => {
                        UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)
                    }
                    weneed_routing_core::ResolveError::EmptyResponse => {
                        UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress)
                    }
                    weneed_routing_core::ResolveError::UnexpectedFamily { .. } => {
                        UdpDispatchError::Dispatch(TcpDispatchError::DnsContract)
                    }
                    weneed_routing_core::ResolveError::Failed(_) => {
                        UdpDispatchError::Dispatch(TcpDispatchError::DnsFailure)
                    }
                })?;
                let first_ip = ips
                    .into_iter()
                    .map(|ip| ip.to_canonical())
                    .find(|ip| !fake_ip.as_ref().is_some_and(|reg| reg.contains_fake_ip(*ip)))
                    .ok_or(UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress))?;
                let resolved = SocketAddr::new(first_ip, target.port());
                self.nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .cache_domain(domain, target.port(), resolved);
                Ok(resolved)
            }
        }
    }
}
