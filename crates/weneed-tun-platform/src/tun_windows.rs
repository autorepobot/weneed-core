// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Safe Windows packet/policy wiring. Construction from an existing owned
//! `Session` performs no additional adapter, route, or host configuration.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    PlatformAddressFamily, PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy,
    PlatformSocketRef,
};
use weneed_tun_tcp::PacketIo;
use weneed_windows_tun::{CreationReceipt, Session, protect_ipv4_socket, protect_ipv6_socket};

/// Packet backend whose adapter belongs exclusively to the supplied Session.
pub struct WindowsPacketIo {
    session: Session,
}

impl WindowsPacketIo {
    /// Transfer the approved, freshly created session to the packet actor.
    #[must_use]
    pub const fn new(session: Session) -> Self {
        Self { session }
    }

    /// Copy this owner's create receipt before transferring it into Core.
    #[must_use]
    pub fn receipt(&self) -> CreationReceipt {
        self.session.receipt().clone()
    }
}

impl PacketIo for WindowsPacketIo {
    fn mtu(&self) -> usize {
        self.session.receipt().mtu
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.session.try_receive()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.session.try_send(packet)
    }
    fn supports_send_parts(&self) -> bool {
        true
    }
    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        self.session.try_send_parts(parts)
    }
    fn close(&mut self) {
        self.session.close();
    }
}

/// Fail-closed per-socket IPv4 interface selection. It cannot select this TUN.
///
/// The caller must identify and approve the desired lower path, and align the
/// Core network authority's local-address selection with that interface. This
/// policy never edits system routes, DNS, metrics, adapters, or sing-tun state.
#[derive(Clone, Debug)]
pub struct WindowsInterfacePolicy {
    interface_index: u32,
    tun_interface_indices: Vec<u32>,
    follow_system: bool,
    fixed: Option<(crate::NetworkInterfaceIdentity, Ipv4Addr)>,
}

impl WindowsInterfacePolicy {
    /// Select an explicit interface while refusing this instance's TUN index.
    ///
    /// # Errors
    /// Returns `InvalidInput` for zero, oversized, or self-TUN interface indices.
    pub fn new(interface_index: u32, tun_interface_index: u32) -> io::Result<Self> {
        if interface_index == 0
            || interface_index > 0x00ff_ffff
            || tun_interface_index == 0 || tun_interface_index > 0x00ff_ffff
            || interface_index == tun_interface_index
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or self-TUN outbound interface",
            ));
        }
        Ok(Self {
            interface_index,
            tun_interface_indices: vec![tun_interface_index],
            follow_system: false,
            fixed: None,
        })
    }

    /// Bind the per-socket protection policy to the source's actual pinned identity.
    ///
    /// # Errors
    /// Returns `InvalidInput` for an invalid identity, local address or self TUN.
    pub fn fixed_ipv4(
        identity: crate::NetworkInterfaceIdentity,
        local: Ipv4Addr,
        tun_interface_index: u32,
    ) -> io::Result<Self> {
        let mut policy = Self::new(identity.interface_index, tun_interface_index)?;
        if identity.luid == 0
            || identity.guid.is_empty()
            || local.is_unspecified()
            || local.is_multicast()
            || local.is_broadcast()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid fixed outbound identity or source",
            ));
        }
        policy.fixed = Some((identity, local));
        Ok(policy)
    }

    /// Select the exact current lease for every new physical socket.
    ///
    /// # Errors
    /// Returns `InvalidInput` for a zero or oversized self-TUN index.
    pub fn follow_system_ipv4(tun_interface_index: u32) -> io::Result<Self> {
        Self::follow_system_ipv4_excluding(&[tun_interface_index])
    }

    /// Select the exact current lease while excluding every owned TUN interface index.
    ///
    /// # Errors
    /// Returns `InvalidInput` when the exclusion list is empty or contains a zero/oversized index.
    pub fn follow_system_ipv4_excluding(tun_interface_indices: &[u32]) -> io::Result<Self> {
        if tun_interface_indices.is_empty()
            || tun_interface_indices
                .iter()
                .any(|&idx| idx == 0 || idx > 0x00ff_ffff)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid self-TUN interface",
            ));
        }
        Ok(Self {
            interface_index: 0,
            tun_interface_indices: tun_interface_indices.to_vec(),
            follow_system: true,
            fixed: None,
        })
    }

    /// Return the exact explicitly chosen lower interface.
    #[must_use]
    pub const fn interface_index(&self) -> u32 {
        self.interface_index
    }
}

impl PlatformSocketPolicy for WindowsInterfacePolicy {
    fn requires_network_path(&self) -> bool {
        self.fixed.is_some() || self.follow_system
    }

    fn validate_network_path(&self, path: &crate::NetworkPath) -> Result<(), PlatformPolicyError> {
        if let Some((identity, local)) = &self.fixed {
            let actual = path
                .interface_identity()
                .ok_or(PlatformPolicyError::Denied)?;
            if actual.interface_index != identity.interface_index
                || actual.luid != identity.luid
                || actual.guid != identity.guid
                || path.id.0 != identity.luid
                || !path.available
                || path.local_address != Some(IpAddr::V4(*local))
            {
                return Err(PlatformPolicyError::Denied);
            }
        }
        if self.follow_system {
            let identity = path
                .interface_identity()
                .ok_or(PlatformPolicyError::Denied)?;
            let source_valid = usable_ipv4_on_path(path).is_some()
                || usable_ipv6_on_path(path).is_some();
            if !path.available
                || !source_valid
                || path.id.0 != identity.luid
                || identity.luid == 0
                || identity.guid.is_empty()
                || identity.incarnation == 0
                || identity.source_epoch == 0
                || identity.interface_index == 0
                || identity.interface_index > 0x00ff_ffff
                || self
                    .tun_interface_indices
                    .contains(&identity.interface_index)
            {
                return Err(PlatformPolicyError::Denied);
            }
        }
        Ok(())
    }

    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        self.protect_lease(descriptor, socket, None)
    }

    fn protect_with_path(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
        path: Option<&crate::NetworkPath>,
    ) -> Result<(), PlatformPolicyError> {
        self.protect_lease(descriptor, socket, path)
    }
}

fn is_usable_v4(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

fn is_usable_v6(addr: Ipv6Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_unicast_link_local()
}

fn usable_ipv4_on_path(path: &crate::NetworkPath) -> Option<Ipv4Addr> {
    std::iter::once(path.local_address)
        .flatten()
        .chain(path.additional_local_addresses().iter().copied())
        .find_map(|ip| match ip {
            IpAddr::V4(v4) if is_usable_v4(v4) => Some(v4),
            _ => None,
        })
}

fn usable_ipv6_on_path(path: &crate::NetworkPath) -> Option<Ipv6Addr> {
    std::iter::once(path.local_address)
        .flatten()
        .chain(path.additional_local_addresses().iter().copied())
        .find_map(|ip| match ip {
            IpAddr::V6(v6) if is_usable_v6(v6) => Some(v6),
            _ => None,
        })
}

const fn map_fixed_validation_error(
    error: weneed_network_source::FixedIpv4ValidationError,
) -> PlatformPolicyError {
    match error {
        weneed_network_source::FixedIpv4ValidationError::InterfaceUnavailable => {
            PlatformPolicyError::InterfaceUnavailable
        }
        weneed_network_source::FixedIpv4ValidationError::SourceAddressUnavailable => {
            PlatformPolicyError::SourceAddressUnavailable
        }
        weneed_network_source::FixedIpv4ValidationError::QueryFailed(_) => {
            PlatformPolicyError::Unavailable
        }
    }
}

impl WindowsInterfacePolicy {
    fn protect_lease(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
        path: Option<&crate::NetworkPath>,
    ) -> Result<(), PlatformPolicyError> {
        let path = if self.follow_system {
            let path = path.ok_or(PlatformPolicyError::Denied)?;
            self.validate_network_path(path)?;
            Some(path)
        } else {
            None
        };
        match descriptor.family() {
            PlatformAddressFamily::Ipv4 => {
                let interface_index = if let Some(path) = path {
                    path.interface_identity()
                        .ok_or(PlatformPolicyError::Denied)?
                        .interface_index
                } else {
                    self.interface_index
                };
                self.validate_current(path)?;
                protect_ipv4_socket(socket.raw_socket(), interface_index)
                    .map_err(|_| PlatformPolicyError::Denied)?;
                self.validate_current(path)
            }
            PlatformAddressFamily::Ipv6 => {
                if self.fixed.is_some() {
                    return Err(PlatformPolicyError::Denied);
                }
                let interface_index = if let Some(path) = path {
                    let identity = path
                        .interface_identity()
                        .ok_or(PlatformPolicyError::Denied)?;
                    let ipv6_idx = weneed_network_source::query_adapter_dns_info()
                        .ok()
                        .and_then(|rows| {
                            rows.into_iter()
                                .find(|row| row.luid == identity.luid && row.ipv6_if_index != 0)
                                .map(|row| row.ipv6_if_index)
                        })
                        .unwrap_or(identity.interface_index);
                    if ipv6_idx == 0 || self.tun_interface_indices.contains(&ipv6_idx) {
                        return Err(PlatformPolicyError::Denied);
                    }
                    ipv6_idx
                } else {
                    self.interface_index
                };
                Self::validate_current_ipv6(path, interface_index)?;
                protect_ipv6_socket(socket.raw_socket(), interface_index)
                    .map_err(|_| PlatformPolicyError::Denied)?;
                Self::validate_current_ipv6(path, interface_index)
            }
        }
    }

    fn validate_current(
        &self,
        path: Option<&crate::NetworkPath>,
    ) -> Result<(), PlatformPolicyError> {
        let fixed = if let Some((identity, local)) = &self.fixed {
            Some((identity, *local))
        } else if let Some(path) = path {
            let identity = path
                .interface_identity()
                .ok_or(PlatformPolicyError::Denied)?;
            let local = usable_ipv4_on_path(path).ok_or(PlatformPolicyError::Denied)?;
            Some((identity, local))
        } else {
            None
        };
        if let Some((identity, local)) = fixed {
            weneed_network_source::validate_fixed_ipv4(
                identity.interface_index,
                identity.luid,
                &identity.guid,
                local,
            )
            .map_err(map_fixed_validation_error)?;
        }
        Ok(())
    }

    fn validate_current_ipv6(
        path: Option<&crate::NetworkPath>,
        ipv6_interface_index: u32,
    ) -> Result<(), PlatformPolicyError> {
        if let Some(path) = path {
            let identity = path
                .interface_identity()
                .ok_or(PlatformPolicyError::Denied)?;
            let local = usable_ipv6_on_path(path).ok_or(PlatformPolicyError::Denied)?;
            weneed_network_source::validate_fixed_ipv6(
                ipv6_interface_index,
                identity.luid,
                &identity.guid,
                local,
            )
            .map_err(map_fixed_validation_error)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_policy_rejects_lease_identity_and_source_mismatch_without_socket() {
        let identity = crate::NetworkInterfaceIdentity {
            interface_index: 7,
            luid: 42,
            guid: "{00000000-0000-0000-0000-000000000007}".into(),
            incarnation: 1,
            source_epoch: 1,
        };
        let local = Ipv4Addr::new(192, 0, 2, 7);
        let policy = WindowsInterfacePolicy::fixed_ipv4(identity.clone(), local, 8).unwrap();
        let valid = crate::NetworkPath::new(crate::PathId(42), Some(local.into()))
            .with_interface_identity(identity.clone());
        assert!(policy.validate_network_path(&valid).is_ok());
        for changed in [
            crate::NetworkPath::new(crate::PathId(42), Some(local.into())),
            valid.clone().with_available(false),
            crate::NetworkPath::new(crate::PathId(42), Some(Ipv4Addr::new(192, 0, 2, 8).into()))
                .with_interface_identity(identity.clone()),
            valid
                .clone()
                .with_interface_identity(crate::NetworkInterfaceIdentity {
                    interface_index: 9,
                    ..identity.clone()
                }),
            valid
                .clone()
                .with_interface_identity(crate::NetworkInterfaceIdentity {
                    luid: 43,
                    ..identity.clone()
                }),
            valid
                .clone()
                .with_interface_identity(crate::NetworkInterfaceIdentity {
                    guid: "different".into(),
                    ..identity
                }),
        ] {
            assert_eq!(
                policy.validate_network_path(&changed),
                Err(PlatformPolicyError::Denied)
            );
        }
    }

    #[test]
    fn follow_policy_uses_lease_identity_and_rejects_self_tun_or_missing_source() {
        let policy = WindowsInterfacePolicy::follow_system_ipv4(8).unwrap();
        assert!(policy.requires_network_path());
        let identity = crate::NetworkInterfaceIdentity {
            interface_index: 42,
            luid: 42,
            guid: "fixture-follow-guid".into(),
            incarnation: 1,
            source_epoch: 1,
        };
        let local = Ipv4Addr::new(192, 0, 2, 42);
        let valid = crate::NetworkPath::new(crate::PathId(42), Some(local.into()))
            .with_interface_identity(identity.clone());
        assert!(policy.validate_network_path(&valid).is_ok());
        for invalid in [
            crate::NetworkPath::new(crate::PathId(42), Some(local.into())),
            valid.clone().with_available(false),
            crate::NetworkPath::new(crate::PathId(42), None)
                .with_interface_identity(identity.clone()),
            valid
                .clone()
                .with_interface_identity(crate::NetworkInterfaceIdentity {
                    interface_index: 8,
                    ..identity.clone()
                }),
            valid
                .clone()
                .with_interface_identity(crate::NetworkInterfaceIdentity {
                    incarnation: 0,
                    ..identity.clone()
                }),
            valid.with_interface_identity(crate::NetworkInterfaceIdentity {
                source_epoch: 0,
                ..identity
            }),
        ] {
            assert_eq!(
                policy.validate_network_path(&invalid),
                Err(PlatformPolicyError::Denied)
            );
        }
    }

    #[test]
    fn refuses_invalid_and_self_tun_interface_without_socket_work() {
        for (selected, tun) in [(0, 5), (1, 0), (5, 5), (0x0100_0000, 5)] {
            assert!(WindowsInterfacePolicy::new(selected, tun).is_err());
        }
        assert_eq!(
            WindowsInterfacePolicy::new(1, 5).unwrap().interface_index(),
            1
        );
    }
}

#[cfg(test)]
mod tun_index_bound_tests {
    use super::*;

    #[test]
    fn oversized_self_tun_indices_rejected_by_policy_new() {
        assert!(
            WindowsInterfacePolicy::new(1_u32, 0x0100_0000_u32).is_err(),
            "oversized self TUN index must be rejected by interface policy constructor"
        );
        assert!(
            WindowsInterfacePolicy::new(7_u32, 0x0100_0005_u32).is_err(),
            "oversized self TUN index must be rejected by interface policy constructor"
        );
        assert!(
            WindowsInterfacePolicy::new(5_u32, 0x0101_0005_u32).is_err(),
            "oversized self TUN index must be rejected by interface policy constructor"
        );
        assert!(
            WindowsInterfacePolicy::new(1_u32, u32::MAX).is_err(),
            "oversized self TUN index must be rejected by interface policy constructor"
        );
    }

    #[test]
    fn valid_and_baseline_rejected_interface_pairs_stay_stable() {
        assert!(WindowsInterfacePolicy::new(1_u32, 5_u32).is_ok());
        assert!(WindowsInterfacePolicy::new(0x00ff_ffff_u32, 8_u32).is_ok());
        assert!(WindowsInterfacePolicy::new(16_u32, 0x00ff_ffff_u32).is_ok());
        assert!(WindowsInterfacePolicy::follow_system_ipv4(5_u32).is_ok());
        assert!(WindowsInterfacePolicy::new(0_u32, 5_u32).is_err());
        assert!(WindowsInterfacePolicy::new(0x0100_0000_u32, 5_u32).is_err());
        assert!(WindowsInterfacePolicy::new(1_u32, 0_u32).is_err());
        assert!(WindowsInterfacePolicy::new(5_u32, 5_u32).is_err());
        assert!(WindowsInterfacePolicy::follow_system_ipv4(0x0100_0000_u32).is_err());
    }
}
