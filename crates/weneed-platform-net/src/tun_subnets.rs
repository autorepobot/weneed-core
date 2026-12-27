// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Active TUN subnet self-loop detection registry shared by [`crate::PlatformNetwork`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use weneed_config_adapter::CoreConfigPlan;

#[derive(Debug)]
struct ActiveTunSubnet {
    tag: Box<str>,
    netns: Option<Box<str>>,
    ipv4: Box<[(Ipv4Addr, u8)]>,
    ipv6: Box<[(Ipv6Addr, u8)]>,
}

impl ActiveTunSubnet {
    fn contains_self_loop_target(&self, ip: IpAddr) -> bool {
        let block_own_ip = cfg!(any(target_os = "macos", target_os = "ios"));
        match ip.to_canonical() {
            IpAddr::V4(target) => {
                (block_own_ip || !self.ipv4.iter().any(|&(local, _)| local == target))
                    && self
                        .ipv4
                        .iter()
                        .any(|&(local, len)| v4_in_prefix(target, local, len))
            }
            IpAddr::V6(target) => {
                (block_own_ip || !self.ipv6.iter().any(|&(local, _)| local == target))
                    && self
                        .ipv6
                        .iter()
                        .any(|&(local, len)| v6_in_prefix(target, local, len))
            }
        }
    }
}

fn v4_in_prefix(ip: Ipv4Addr, net: Ipv4Addr, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    if plen >= 32 {
        return ip == net;
    }
    let mask = u32::MAX << (32 - plen);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn v6_in_prefix(ip: Ipv6Addr, net: Ipv6Addr, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    if plen >= 128 {
        return ip == net;
    }
    let mask = u128::MAX << (128 - plen);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

/// All physical dialers and dispatchers in a generation share one device list.
/// A device's resolved prefixes supersede its configured geometry as one unit.
#[derive(Clone, Default)]
pub struct ActiveTunSubnets {
    devices: Arc<RwLock<Vec<ActiveTunSubnet>>>,
}

impl ActiveTunSubnets {
    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        let devices = config
            .tuns()
            .iter()
            .map(|tun| ActiveTunSubnet {
                tag: tun.tag().into(),
                netns: tun.netns().map(Box::from),
                ipv4: tun.ipv4_addresses().into(),
                ipv6: tun.ipv6_addresses().into(),
            })
            .collect();
        Self {
            devices: Arc::new(RwLock::new(devices)),
        }
    }

    /// Publish the effective addresses chosen for this packet device. The same
    /// address can still be a neighbor on another device in this namespace.
    pub fn set_runtime(
        &self,
        tag: &str,
        netns: Option<&str>,
        ipv4: &[(Ipv4Addr, u8)],
        ipv6: &[(Ipv6Addr, u8)],
    ) {
        let resolved = ActiveTunSubnet {
            tag: tag.into(),
            netns: netns.map(Box::from),
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
        };
        let mut devices = self
            .devices
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(device) = devices
            .iter_mut()
            .find(|device| device.tag.as_ref() == tag && device.netns.as_deref() == netns)
        {
            *device = resolved;
        } else {
            devices.push(resolved);
        }
    }

    #[must_use]
    pub fn is_self_loop(&self, netns: Option<&str>, target_ip: IpAddr) -> bool {
        self.devices
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|device| {
                device.netns.as_deref() == netns && device.contains_self_loop_target(target_ip)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_address_exception_is_scoped_to_one_tun() {
        let v4 = |host| Ipv4Addr::new(192, 0, 2, host);
        let v6 = |host| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host);
        let subnets = ActiveTunSubnets::default();
        subnets.set_runtime("a", None, &[(v4(1), 24)], &[(v6(1), 64)]);
        let active = subnets.clone();
        assert!(active.is_self_loop(None, v4(5).into()));
        subnets.set_runtime(
            "a",
            None,
            &[(v4(1), 24), (v4(5), 24)],
            &[(v6(1), 64), (v6(5), 64)],
        );
        let block_own_ip = cfg!(any(target_os = "macos", target_os = "ios"));
        for target in [v4(1).into(), v4(5).into(), v6(1).into(), v6(5).into()] {
            assert_eq!(active.is_self_loop(None, target), block_own_ip, "{target}");
        }
        for neighbor in [v4(9).into(), v6(9).into()] {
            assert!(subnets.is_self_loop(None, neighbor), "{neighbor}");
        }
        for outside in ["198.51.100.1", "2001:db9::1"] {
            assert!(!subnets.is_self_loop(None, outside.parse().expect("outside address")));
        }

        // The first TUN's own addresses are neighbors of the second TUN.
        subnets.set_runtime("b", None, &[(v4(9), 24)], &[(v6(9), 64)]);
        for target in [v4(1).into(), v6(1).into()] {
            assert!(subnets.is_self_loop(None, target), "{target}");
            assert!(!subnets.is_self_loop(Some("other"), target), "{target}");
        }
    }
}
