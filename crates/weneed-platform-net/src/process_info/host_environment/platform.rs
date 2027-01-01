// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native collection is best-effort. Keep partial results and make unsupported
//! sources distinct from failed OS calls without putting network identifiers in logs.
use std::net::IpAddr;
use weneed_routing_core::{
    HostInterfaceSnapshot, HostNetworkSnapshot, HostNetworkType, canonicalize_ip,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Quality {
    Complete,
    Partial,
    Failed,
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    Unsupported,
}

impl Quality {
    pub(super) fn warning(self) -> Option<&'static str> {
        match self {
            Self::Complete => None,
            Self::Failed => {
                Some("host network query failed; unavailable attributes remain unknown")
            }
            Self::Partial => Some("host network query incomplete; using only observed attributes"),
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd"
            )))]
            Self::Unsupported => {
                Some("a host network attribute source is unavailable on this system")
            }
        }
    }
}

pub(super) struct Observation {
    pub(super) snapshot: HostNetworkSnapshot,
    pub(super) quality: Quality,
}

impl Observation {
    #[cfg(test)]
    pub(super) fn complete(snapshot: HostNetworkSnapshot) -> Self {
        Self {
            snapshot,
            quality: Quality::Complete,
        }
    }

    pub(super) fn failed() -> Self {
        Self {
            snapshot: HostNetworkSnapshot::default(),
            quality: Quality::Failed,
        }
    }
}

pub(super) fn is_tun_like_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("tun")
        || lower.starts_with("utun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.starts_with("gif")
        || lower.starts_with("stf")
        || lower == "lo"
        || lower == "lo0"
        || lower.contains("wintun")
        || lower.contains("wireguard")
}

fn classify_interface_type(name: &str, friendly: &str) -> HostNetworkType {
    let n = name.to_ascii_lowercase();
    let f = friendly.to_ascii_lowercase();
    let has = |needle: &str| n.contains(needle) || f.contains(needle);
    if has("wlan") || has("wi-fi") || has("wifi") || n.starts_with("wl") || n.starts_with("ath") {
        HostNetworkType::Wifi
    } else if has("wwan")
        || has("cellular")
        || has("rmnet")
        || has("pdp_ip")
        || has("ccmni")
        || has("mobile")
        || has("lte")
        || has("5g")
    {
        HostNetworkType::Cellular
    } else if n.starts_with("eth")
        || n.starts_with("en")
        || n.starts_with("em")
        || n.starts_with("igb")
        || n.starts_with("ix")
        || n.starts_with("vtnet")
        || n.starts_with("re")
        || n.starts_with("bge")
        || f.contains("ethernet")
    {
        HostNetworkType::Ethernet
    } else {
        HostNetworkType::Other
    }
}

fn push_unique_ip(out: &mut Vec<IpAddr>, ip: IpAddr) {
    let canonical = canonicalize_ip(ip);
    if !canonical.is_unspecified() && !out.contains(&canonical) {
        out.push(canonical);
    }
}

fn finalize_host_snapshot(
    interfaces: Vec<HostInterfaceSnapshot>,
    network_is_expensive: Option<bool>,
    network_is_constrained: Option<bool>,
) -> HostNetworkSnapshot {
    let mut default_addrs = Vec::new();
    let mut network_type = None;
    let mut wifi_ssid = None;
    let mut primary_bssid = None;

    for iface in &interfaces {
        if iface.is_default {
            if network_type.is_none() {
                network_type = Some(iface.network_type);
            }
            if wifi_ssid.is_none() {
                wifi_ssid.clone_from(&iface.wifi_ssid);
            }
            if primary_bssid.is_none() {
                primary_bssid.clone_from(&iface.wifi_bssid);
            }
            for &ip in &iface.addresses {
                push_unique_ip(&mut default_addrs, ip);
            }
        }
    }

    // Interface order is not evidence of the default route. An active
    // Wi-Fi identity can still be known when the default is not.
    if wifi_ssid.is_none() {
        wifi_ssid = interfaces.iter().find_map(|iface| iface.wifi_ssid.clone());
    }
    if primary_bssid.is_none() {
        primary_bssid = interfaces.iter().find_map(|iface| iface.wifi_bssid.clone());
    }

    HostNetworkSnapshot {
        network_type,
        wifi_ssid,
        wifi_bssid: primary_bssid,
        network_is_expensive,
        network_is_constrained,
        default_interface_addresses: default_addrs.into_boxed_slice(),
        interfaces: interfaces.into_boxed_slice(),
    }
}

#[cfg(windows)]
fn classify_windows_network_type(
    if_type: u32,
    has_wifi_conn: bool,
    name: &str,
    friendly_name: &str,
) -> HostNetworkType {
    if has_wifi_conn || if_type == 71 {
        HostNetworkType::Wifi
    } else if matches!(if_type, 243 | 244) {
        HostNetworkType::Cellular
    } else if if_type == 6 {
        HostNetworkType::Ethernet
    } else {
        classify_interface_type(name, friendly_name)
    }
}

#[cfg(windows)]
pub(super) fn collect() -> Observation {
    use weneed_network_source::windows_wlan::{WifiObservationStatus, observe_wifi_interfaces};
    let Ok(adapters) = weneed_network_source::query_adapter_dns_info() else {
        return Observation::failed();
    };
    let wifi = observe_wifi_interfaces();
    let wifi_connections = wifi.connections;
    let mut interfaces = Vec::new();
    let mut primary_expensive: Option<bool> = None;
    let mut primary_constrained: Option<bool> = None;
    for adapter in adapters {
        if !adapter.is_up
            || adapter.is_loopback
            || adapter.is_tunnel
            || is_tun_like_name(&adapter.name)
            || is_tun_like_name(&adapter.friendly_name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for &ip in &adapter.ipv4_addresses {
            push_unique_ip(&mut addrs, IpAddr::V4(ip));
        }
        for &ip in &adapter.ipv6_addresses {
            push_unique_ip(&mut addrs, IpAddr::V6(ip));
        }
        let norm_guid = weneed_network_source::windows_wlan::normalize_adapter_guid(&adapter.name);
        let wifi_conn = norm_guid.as_deref().and_then(|guid| {
            wifi_connections
                .iter()
                .find(|conn| conn.interface_guid == guid)
        });
        let cost = weneed_network_source::windows_wlan::probe_adapter_network_cost(
            &adapter.name,
            adapter.if_type,
            wifi_conn.and_then(|c| c.profile_name.as_deref()),
        );
        let is_default = adapter.has_default_route_v4 || adapter.has_default_route_v6;
        if is_default {
            if primary_expensive.is_none() {
                primary_expensive = cost.is_expensive;
            }
            if primary_constrained.is_none() {
                primary_constrained = cost.is_constrained;
            }
        }
        let iface_name = if adapter.friendly_name.is_empty() {
            adapter.name.as_str()
        } else {
            adapter.friendly_name.as_str()
        };
        interfaces.push(HostInterfaceSnapshot {
            name: Box::from(iface_name),
            network_type: classify_windows_network_type(
                adapter.if_type,
                wifi_conn.is_some(),
                &adapter.name,
                &adapter.friendly_name,
            ),
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: cost.is_expensive.unwrap_or(false),
            is_constrained: cost.is_constrained.unwrap_or(false),
            wifi_ssid: wifi_conn
                .and_then(|c| c.ssid.as_deref())
                .map(Box::<str>::from),
            wifi_bssid: wifi_conn
                .and_then(|c| c.bssid.as_deref())
                .map(Box::<str>::from),
        });
    }
    // A missing or disabled WLAN service is normal on an Ethernet-only host.
    let quality = if interfaces
        .iter()
        .any(|item| item.network_type == HostNetworkType::Wifi)
    {
        match wifi.status {
            WifiObservationStatus::Complete => Quality::Complete,
            WifiObservationStatus::Failed => Quality::Partial,
            WifiObservationStatus::Unavailable => Quality::Unsupported,
        }
    } else {
        Quality::Complete
    };
    Observation {
        snapshot: finalize_host_snapshot(interfaces, primary_expensive, primary_constrained),
        quality,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn collect() -> Observation {
    use weneed_network_source::linux::{
        IFF_POINTOPOINT, detect_default_ipv4_interface, detect_default_ipv6_interface,
        query_linux_interfaces,
    };

    let Ok(raw_ifaces) = query_linux_interfaces() else {
        return Observation::failed();
    };
    let ipv4 = detect_default_ipv4_interface();
    let ipv6 = detect_default_ipv6_interface();
    let partial = ipv4.is_err() || ipv6.is_err();
    let def_v4 = ipv4.ok().flatten().map(|d| d.interface.name);
    let def_v6 = ipv6.ok().flatten().map(|d| d.interface.name);

    let mut interfaces = Vec::new();
    for info in raw_ifaces {
        if !info.is_up()
            || info.is_loopback()
            || (info.flags & IFF_POINTOPOINT) != 0
            || is_tun_like_name(&info.name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for addr in &info.addresses {
            push_unique_ip(&mut addrs, addr.addr);
        }
        let wireless_sysfs = std::path::Path::new("/sys/class/net")
            .join(&info.name)
            .join("wireless")
            .exists();
        let net_type = if wireless_sysfs {
            HostNetworkType::Wifi
        } else {
            classify_interface_type(&info.name, "")
        };
        let is_default = def_v4.as_deref() == Some(info.name.as_str())
            || def_v6.as_deref() == Some(info.name.as_str());
        interfaces.push(HostInterfaceSnapshot {
            name: info.name.into_boxed_str(),
            network_type: net_type,
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: None,
            wifi_bssid: None,
        });
    }
    Observation {
        snapshot: finalize_host_snapshot(interfaces, None, None),
        quality: if partial {
            Quality::Partial
        } else {
            Quality::Complete
        },
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) fn collect() -> Observation {
    use weneed_network_source::HostInterfaceKind;
    use weneed_network_source::darwin::{
        IFF_LOOPBACK, IFF_POINTOPOINT, detect_default_darwin_interface, query_darwin_interfaces,
    };

    let Ok(raw_ifaces) = query_darwin_interfaces() else {
        return Observation::failed();
    };

    let ipv4 = detect_default_darwin_interface(false);
    let ipv6 = detect_default_darwin_interface(true);
    let partial = ipv4.is_err() || ipv6.is_err();
    let (def_v4, def_v6) = (ipv4.ok().flatten(), ipv6.ok().flatten());

    let mut interfaces = Vec::new();
    for info in raw_ifaces {
        if !info.is_up()
            || (info.flags & IFF_LOOPBACK) != 0
            || ((info.flags & IFF_POINTOPOINT) != 0 && info.kind != HostInterfaceKind::Cellular)
            || is_tun_like_name(&info.name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for addr in &info.addresses {
            push_unique_ip(&mut addrs, addr.addr);
        }
        let net_type = match info.kind {
            HostInterfaceKind::Wifi => HostNetworkType::Wifi,
            HostInterfaceKind::Cellular => HostNetworkType::Cellular,
            HostInterfaceKind::Ethernet => HostNetworkType::Ethernet,
            HostInterfaceKind::Other => classify_interface_type(&info.name, ""),
        };
        let is_default = def_v4.as_deref() == Some(info.name.as_str())
            || def_v6.as_deref() == Some(info.name.as_str());
        interfaces.push(HostInterfaceSnapshot {
            name: info.name.into_boxed_str(),
            network_type: net_type,
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: None,
            wifi_bssid: None,
        });
    }

    #[cfg(target_os = "ios")]
    if !partial
        && !interfaces.iter().any(|i| i.is_default)
        && let Some(first) = interfaces.first_mut()
    {
        first.is_default = true;
    }

    Observation {
        snapshot: finalize_host_snapshot(interfaces, None, None),
        quality: if partial {
            Quality::Partial
        } else {
            Quality::Complete
        },
    }
}

#[cfg(target_os = "freebsd")]
pub(super) fn collect() -> Observation {
    use weneed_network_source::freebsd::{
        detect_default_freebsd_interface, query_freebsd_interfaces,
    };

    const BSD_IFF_LOOPBACK: u32 = 0x8;
    const BSD_IFF_POINTOPOINT: u32 = 0x10;

    let Ok(raw_ifaces) = query_freebsd_interfaces() else {
        return Observation::failed();
    };
    let ipv4 = detect_default_freebsd_interface(None, false);
    let ipv6 = detect_default_freebsd_interface(None, true);
    let partial = ipv4.is_err() || ipv6.is_err();
    let (def_v4, def_v6) = (ipv4.ok().flatten(), ipv6.ok().flatten());

    let mut interfaces = Vec::new();
    for info in raw_ifaces {
        if !info.is_up()
            || (info.flags & (BSD_IFF_LOOPBACK | BSD_IFF_POINTOPOINT)) != 0
            || is_tun_like_name(&info.name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for addr in &info.addresses {
            push_unique_ip(&mut addrs, addr.addr);
        }
        let is_default = def_v4.as_deref() == Some(info.name.as_str())
            || def_v6.as_deref() == Some(info.name.as_str());
        interfaces.push(HostInterfaceSnapshot {
            name: info.name.clone().into_boxed_str(),
            network_type: classify_interface_type(&info.name, ""),
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: None,
            wifi_bssid: None,
        });
    }
    Observation {
        snapshot: finalize_host_snapshot(interfaces, None, None),
        quality: if partial {
            Quality::Partial
        } else {
            Quality::Complete
        },
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
pub(super) fn collect() -> Observation {
    Observation {
        snapshot: HostNetworkSnapshot::default(),
        quality: Quality::Unsupported,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfirmed_default_does_not_inherit_the_first_active_interface() {
        let wifi = HostInterfaceSnapshot {
            network_type: HostNetworkType::Wifi,
            wifi_ssid: Some("local".into()),
            name: "wlan".into(),
            addresses: Box::new([IpAddr::from([192, 0, 2, 4])]),
            ..Default::default()
        };
        let view = finalize_host_snapshot(vec![wifi.clone()], None, None);
        assert_eq!(view.network_type, None);
        assert_eq!(view.wifi_ssid.as_deref(), Some("local"));
        assert!(view.default_interface_addresses.is_empty());
        assert_eq!(view.interfaces[0].addresses, wifi.addresses);
        let ethernet = HostInterfaceSnapshot {
            network_type: HostNetworkType::Ethernet,
            is_default: true,
            addresses: Box::new([IpAddr::from([192, 0, 2, 5])]),
            ..Default::default()
        };
        let known = finalize_host_snapshot(vec![wifi, ethernet.clone()], None, None);
        assert_eq!(known.network_type, Some(HostNetworkType::Ethernet));
        assert_eq!(known.default_interface_addresses, ethernet.addresses);
        assert_eq!(known.network_is_expensive, None);
        assert_eq!(known.network_is_constrained, None);
    }
}
