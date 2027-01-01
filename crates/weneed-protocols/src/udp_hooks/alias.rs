// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A virtual address may be recycled while a previous reply is still in flight.
//! An observation does not extend or own the registry's allocation.

use super::{IpAddr, TcpDispatchError, UdpDispatchError};
use std::sync::{Arc, Weak};
use weneed_dns::config_driven_dns::fake_ip::{FakeIpRegistry, FakeIpReverseLookup};
use weneed_routing_core::DomainName;

#[derive(Debug)]
pub struct UdpTargetLease {
    registry: Weak<FakeIpRegistry>,
    address: IpAddr,
    name: DomainName,
}

impl UdpTargetLease {
    /// Capture the current name without resolving it or refreshing its TTL.
    ///
    /// # Errors
    /// An address in the synthetic range without a live name cannot be sent.
    pub fn observe(
        registry: &Arc<FakeIpRegistry>,
        address: IpAddr,
    ) -> Result<Option<Arc<Self>>, UdpDispatchError> {
        if !registry.contains_fake_ip(address) {
            return Ok(None);
        }
        match registry.lookup_ip(address, std::time::Instant::now()) {
            FakeIpReverseLookup::Mapped(name) => Ok(Some(Arc::new(Self {
                registry: Arc::downgrade(registry),
                address,
                name,
            }))),
            FakeIpReverseLookup::NotFakeIp | FakeIpReverseLookup::UnmappedInFakeRange => {
                Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
            }
        }
    }

    #[must_use]
    pub fn is_current(&self) -> bool {
        self.registry.upgrade().is_some_and(|registry| {
            matches!(registry.lookup_ip(self.address, std::time::Instant::now()),
                FakeIpReverseLookup::Mapped(ref domain) if self.matches(domain))
        })
    }

    #[must_use]
    pub fn matches(&self, domain: &DomainName) -> bool {
        self.name
            .as_str()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(domain.as_str().trim_end_matches('.'))
    }
}
