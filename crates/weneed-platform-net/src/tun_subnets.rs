// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Active TUN subnet self-loop detection registry shared by [`crate::PlatformNetwork`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use weneed_config_adapter::{CoreConfigPlan, NativeTunPlan};

#[derive(Clone, Debug)]
pub struct ActiveTunSubnet {
    pub netns: Option<Box<str>>,
    pub ipv4: Vec<(Ipv4Addr, u8, Ipv4Addr)>,
    pub ipv6: Vec<(Ipv6Addr, u8, Ipv6Addr)>,
}

impl ActiveTunSubnet {
    #[must_use]
    pub fn from_tun_plan(tun: &NativeTunPlan) -> Self {
        Self {
            netns: tun.netns().map(Box::from),
            ipv4: tun
                .ipv4_addresses()
                .iter()
                .map(|&(ip, plen)| (ip, plen, ip))
                .collect(),
            ipv6: tun
                .ipv6_addresses()
                .iter()
                .map(|&(ip, plen)| (ip, plen, ip))
                .collect(),
        }
    }

    #[cfg(feature = "tun-tcp")]
    #[must_use]
    pub fn from_addresses(
        netns: Option<Box<str>>,
        addrs: weneed_tun_tcp::TunInterfaceAddresses,
    ) -> Self {
        Self {
            netns,
            ipv4: addrs
                .ipv4
                .into_iter()
                .map(|(ip, plen)| (ip, plen, ip))
                .collect(),
            ipv6: addrs
                .ipv6
                .into_iter()
                .map(|(ip, plen)| (ip, plen, ip))
                .collect(),
        }
    }

    fn contains_self_loop_target(&self, ip: IpAddr) -> bool {
        let block_own_ip = cfg!(any(target_os = "macos", target_os = "ios"));
        match ip.to_canonical() {
            IpAddr::V4(target) => self.ipv4.iter().any(|&(local, plen, _)| {
                v4_in_prefix(target, local, plen) && (block_own_ip || target != local)
            }),
            IpAddr::V6(target) => self.ipv6.iter().any(|&(local, plen, _)| {
                v6_in_prefix(target, local, plen) && (block_own_ip || target != local)
            }),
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

#[derive(Clone, Default)]
pub struct ActiveTunSubnets {
    configured: Arc<[ActiveTunSubnet]>,
    runtime: Arc<Mutex<Vec<ActiveTunSubnet>>>,
}

impl ActiveTunSubnets {
    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        let configured: Arc<[ActiveTunSubnet]> = config
            .tuns()
            .iter()
            .map(ActiveTunSubnet::from_tun_plan)
            .collect();
        Self {
            configured,
            runtime: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn push_runtime(&self, subnet: ActiveTunSubnet) {
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(subnet);
    }

    #[must_use]
    pub fn is_self_loop(&self, netns: Option<&str>, target_ip: IpAddr) -> bool {
        if self
            .configured
            .iter()
            .any(|tun| tun.netns.as_deref() == netns && tun.contains_self_loop_target(target_ip))
        {
            return true;
        }
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime
            .iter()
            .any(|tun| tun.netns.as_deref() == netns && tun.contains_self_loop_target(target_ip))
    }
}
