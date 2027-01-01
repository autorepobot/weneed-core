// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Validate global device ownership separately from per-namespace route ownership.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use super::{NativeTunDnsMode, NativeTunPlan, TunHostPlatform, linux_rules};
use crate::{NativeNetworkNamespaceKind, NativeNetworkNamespacePlan, resolve_linux_netns_path};

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Namespace<'a> {
    Current,
    Existing(Cow<'a, str>),
    Unshared(&'a str),
}

fn namespace<'a>(name: Option<&str>, declared: &'a [NativeNetworkNamespacePlan]) -> Namespace<'a> {
    let Some(name) = name else {
        return Namespace::Current;
    };
    match declared.iter().find(|entry| entry.tag.as_ref() == name) {
        Some(entry) => match &entry.kind {
            NativeNetworkNamespaceKind::Existing { path } => {
                Namespace::Existing(Cow::Borrowed(path))
            }
            NativeNetworkNamespaceKind::Unshare { .. } => Namespace::Unshared(&entry.tag),
        },
        None => Namespace::Existing(Cow::Owned(resolve_linux_netns_path(name))),
    }
}

pub(in crate::native) fn validate_group(
    tuns: &[NativeTunPlan],
    platform: TunHostPlatform,
    declared: &[NativeNetworkNamespacePlan],
) -> Result<(), &'static str> {
    if tuns.len() > 16 {
        return Err("at most 16 TUN inbounds are supported");
    }
    let mut descriptors = HashSet::new();
    let mut proxy = false;
    for tun in tuns {
        if let Some(fd) = tun.file_descriptor()
            && !descriptors.insert(fd)
        {
            return Err("multiple TUN inbounds cannot share the same fileDescriptor");
        }
        if tun.platform_http_proxy_enabled() {
            if proxy {
                return Err("only one TUN inbound may enable platform.httpProxy");
            }
            proxy = true;
        }
    }
    if platform != TunHostPlatform::Linux || !tuns.iter().any(|tun| tun.netns().is_some()) {
        return platform.validate_tun_domain(tuns);
    }
    // This phase performs no filesystem access. Preparation can also compare
    // the identities of opened namespace handles, including bind mounts.
    let mut groups = BTreeMap::new();
    for tun in tuns {
        groups
            .entry(namespace(tun.netns(), declared))
            .or_insert_with(Vec::new)
            .push(tun);
    }
    for group in groups.into_values() {
        platform.validate_tun_domain(group)?;
    }
    Ok(())
}

#[derive(Default)]
struct InterfaceNames<'a> {
    exact: HashMap<Cow<'a, str>, bool>,
    #[cfg(windows)]
    windows: weneed_windows_tun::AdapterNameSet,
}

impl<'a> InterfaceNames<'a> {
    fn insert(
        &mut self,
        platform: TunHostPlatform,
        tun: &'a NativeTunPlan,
    ) -> Result<(), &'static str> {
        let Some(name) = tun.interface_name() else {
            return Ok(());
        };
        let available = match platform {
            #[cfg(windows)]
            TunHostPlatform::Windows => self
                .windows
                .insert(name)
                .map_err(|_| "Windows TUN interfaceName comparison failed")?,
            // Offline Windows profile checks elsewhere cannot consult the Windows
            // ordinal table. The destination always repeats native admission.
            #[cfg(not(windows))]
            TunHostPlatform::Windows => self
                .exact
                .insert(Cow::Owned(name.to_ascii_lowercase()), false)
                .is_none(),
            _ => {
                let template = platform == TunHostPlatform::Linux
                    && tun.linux_tun_name_template() == Some(true);
                self.exact
                    .insert(Cow::Borrowed(name), template)
                    .is_none_or(|prior| prior && template)
            }
        };
        available
            .then_some(())
            .ok_or("duplicate TUN interfaceName in the same network namespace")
    }
}

impl TunHostPlatform {
    /// Check devices sharing a single routing environment. Linux callers group
    /// by network namespace. FreeBSD callers group by capture FIB, independently
    /// of the outbound escape FIB.
    ///
    /// # Errors
    /// Returns the first conflicting device, DNS publisher or routing policy.
    pub fn validate_tun_domain<'a>(
        self,
        devices: impl IntoIterator<Item = &'a NativeTunPlan>,
    ) -> Result<(), &'static str> {
        let mut names = InterfaceNames::default();
        let mut addresses = HashSet::new();
        let mut redirect = false;
        let mut publisher = false;
        let mut automatic = Vec::new();
        let mut vpn = false;
        let mut count = 0usize;
        for tun in devices {
            count += 1;
            if count > 16 {
                return Err("at most 16 TUN inbounds are supported");
            }
            names.insert(self, tun)?;
            for &(address, _) in tun.ipv4_addresses() {
                if !addresses.insert(IpAddr::V4(address)) {
                    return Err("duplicate TUN IPv4 address in the same network namespace");
                }
            }
            for &(address, _) in tun.ipv6_addresses() {
                if !addresses.insert(IpAddr::V6(address)) {
                    return Err("duplicate TUN IPv6 address in the same network namespace");
                }
            }
            if tun.auto_redirect().enabled {
                if redirect {
                    return Err(
                        "only one TUN inbound per network namespace may enable autoRedirect",
                    );
                }
                redirect = true;
            }
            if matches!(
                tun.dns_mode(),
                NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
            ) {
                if publisher {
                    return Err(
                        "multiple TUN inbounds publishing system DNS conflict in the same network namespace",
                    );
                }
                publisher = true;
            }
            if tun.route().auto_route() {
                automatic.push(tun);
            }
            vpn |= tun.file_descriptor().is_some() || tun.is_ios_embedded_packet_flow();
        }
        if count < 2 {
            return Ok(());
        }
        match self {
            Self::Android if vpn => Err("Android VpnService supports only one TUN inbound"),
            Self::Ios if vpn => Err("iOS system VPN supports only one TUN inbound"),
            _ if automatic.len() < 2 => Ok(()),
            Self::Windows => Err("only one Windows TUN inbound may enable autoRoute"),
            Self::MacOs => Err("only one macOS TUN inbound may enable autoRoute"),
            Self::FreeBsd => {
                Err("only one FreeBSD TUN inbound per capture FIB may enable autoRoute")
            }
            Self::Linux => linux_rules::validate_owners(&automatic),
            _ => Ok(()),
        }
    }
}
