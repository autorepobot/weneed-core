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

/// A set of resolved devices pending successful packet stack startup.
/// Discarding it leaves the shared registry untouched.
#[must_use]
pub struct RuntimeSubnetUpdate<'a> {
    registry: &'a ActiveTunSubnets,
    resolved: Vec<ActiveTunSubnet>,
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
        let mut update = self.begin_runtime_update();
        update.stage(tag, netns, ipv4, ipv6);
        update.commit();
    }

    /// Prepare a batch without holding a registry lock during device startup.
    pub fn begin_runtime_update(&self) -> RuntimeSubnetUpdate<'_> {
        RuntimeSubnetUpdate {
            registry: self,
            resolved: Vec::new(),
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

impl RuntimeSubnetUpdate<'_> {
    pub fn stage(
        &mut self,
        tag: &str,
        netns: Option<&str>,
        ipv4: &[(Ipv4Addr, u8)],
        ipv6: &[(Ipv6Addr, u8)],
    ) {
        self.resolved.push(ActiveTunSubnet {
            tag: tag.into(),
            netns: netns.map(Box::from),
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
        });
    }

    /// Publish both address families for every staged device in one write.
    pub fn commit(self) {
        if self.resolved.is_empty() {
            return;
        }
        let mut devices = self.registry
            .devices
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for resolved in self.resolved {
            if let Some(device) = devices
                .iter_mut()
                .find(|device| device.tag == resolved.tag && device.netns == resolved.netns)
            {
                *device = resolved;
            } else {
                devices.push(resolved);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_batch_is_private_until_commit_and_keeps_other_namespaces() {
        let registry = ActiveTunSubnets::default();
        let reader = registry.clone();
        let old = [(Ipv4Addr::new(192, 0, 2, 1), 24)];
        let new = [(Ipv4Addr::new(203, 0, 113, 1), 24)];
        let v6 = [("2001:db8::1".parse().expect("IPv6 address"), 64)];
        let old_neighbor = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let new_neighbor = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let v6_neighbor = "2001:db8::9".parse().expect("IPv6 neighbor");
        registry.set_runtime("first", None, &old, &[]);
        for commit in [false, true] {
            let mut update = registry.begin_runtime_update();
            update.stage("first", None, &new, &[]);
            update.stage("second", None, &[], &v6);
            registry.set_runtime("first", Some("other"), &old, &[]);
            assert!(reader.is_self_loop(None, old_neighbor));
            assert!(!reader.is_self_loop(None, new_neighbor));
            assert!(!reader.is_self_loop(None, v6_neighbor));
            if commit { update.commit(); } else { drop(update); }
            assert_eq!(reader.is_self_loop(None, old_neighbor), !commit);
            assert_eq!(reader.is_self_loop(None, new_neighbor), commit);
            assert_eq!(reader.is_self_loop(None, v6_neighbor), commit);
            assert!(reader.is_self_loop(Some("other"), old_neighbor));
            assert!(!reader.is_self_loop(Some("other"), new_neighbor));
        }
    }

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
