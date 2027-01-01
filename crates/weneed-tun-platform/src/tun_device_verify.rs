#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Pure-safe cross-platform TUN kernel readback, interface verification, and duplicate-device
//! detection helpers.
//!
//! Shared across Darwin (`darwin_tun_runtime`), FreeBSD (`freebsd_tun_runtime`), and Linux
//! (`linux_tun_runtime`) so every verification invariant is exercised directly by cross-platform
//! unit tests without requiring platform-specific kernel FDs.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use weneed_config_adapter::NativeTunPlan;
use weneed_tun_tcp::PiHeaderFlavor;

#[cfg(any(test, target_os = "linux"))]
pub(crate) mod linux;
#[cfg(test)]
mod linux_opened_tests;

/// Snapshot of an existing OS TUN interface queried from the kernel (`getifaddrs` / ioctl).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedTunInterface<'a> {
    pub name: &'a str,
    pub is_up: bool,
    pub mtu: Option<u32>,
    pub addresses: Vec<(IpAddr, u8)>,
}

/// Verified IPv4/IPv6 prefixes and MTU read back from an existing kernel TUN interface.
pub type VerifiedTunGeometry = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>, u16);

fn v4_cidrs_overlap(a_ip: Ipv4Addr, a_len: u8, b_ip: Ipv4Addr, b_len: u8) -> bool {
    let common = a_len.min(b_len);
    if common == 0 {
        return true;
    }
    let mask = !0_u32 << (32 - u32::from(common));
    (u32::from(a_ip) & mask) == (u32::from(b_ip) & mask)
}

fn v6_cidrs_overlap(a_ip: Ipv6Addr, a_len: u8, b_ip: Ipv6Addr, b_len: u8) -> bool {
    let common = a_len.min(b_len);
    if common == 0 {
        return true;
    }
    let mask = !0_u128 << (128 - u32::from(common));
    (u128::from(a_ip) & mask) == (u128::from(b_ip) & mask)
}

/// Verifies that an explicit configured `interfaceName` matches the kernel interface name
/// resolved from an externally passed `fileDescriptor`.
///
/// # Errors
/// Returns `InvalidInput` when `expected` is `Some` and disagrees with `actual`.
pub fn verify_fd_ifname(platform: &str, expected: Option<&str>, actual: &str) -> io::Result<()> {
    if let Some(exp) = expected
        && exp != actual
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{platform} TUN interfaceName {exp:?} does not match fileDescriptor kernel interface {actual:?}"
            ),
        ));
    }
    Ok(())
}

/// Resolves the Darwin `packetInformation` PI header framing mode for a `fileDescriptor` TUN.
///
/// Explicit `platform.darwin.packetInformation` is always honored; when omitted, a real kernel
/// `utun` socket (identified via `getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)`) uses
/// [`PiHeaderFlavor::Darwin`] and a non-utun FD uses [`PiHeaderFlavor::None`].
#[must_use]
pub const fn resolve_darwin_fd_pi_flavor(
    explicit_packet_information: Option<bool>,
    detected_utun_ifname: Option<&str>,
) -> PiHeaderFlavor {
    match explicit_packet_information {
        Some(false) => PiHeaderFlavor::None,
        Some(true) => PiHeaderFlavor::Darwin,
        None => {
            if detected_utun_ifname.is_some() {
                PiHeaderFlavor::Darwin
            } else {
                PiHeaderFlavor::None
            }
        }
    }
}

/// Verifies an existing kernel TUN interface (`fileDescriptor` or `externalDevice: true`) for
/// `IFF_UP`, configured `address` presence (or `effectivePrefixes` readback when `address` is
/// omitted), `FakeIP` non-overlap, and `mtu` consistency / IPv6 `>= 1280` enforcement.
///
/// # Errors
/// Returns an `io::Error` if the interface is missing, down, missing configured addresses, has
/// zero or `> 8` effective prefixes, overlaps a `FakeIP` range, or fails MTU validation.
#[allow(
    clippy::too_many_lines,
    reason = "verifies platform label, kernel snapshot, name, plan, FakeIP ranges, and MTU policy explicitly in one deterministic check"
)]
pub fn verify_and_readback_existing_tun_interface(
    platform: &str,
    iface: Option<&ObservedTunInterface<'_>>,
    ifname: &str,
    tun: &NativeTunPlan,
    fake_ip_v4: &[(Ipv4Addr, u8)],
    fake_ip_v6: &[(Ipv6Addr, u8)],
    require_mtu: bool,
) -> io::Result<VerifiedTunGeometry> {
    let iface = iface.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{platform} TUN interface {ifname} does not exist"),
        )
    })?;
    if !iface.is_up {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("{platform} TUN interface {ifname} is not UP"),
        ));
    }

    let mut v4 = Vec::new();
    if !tun.ipv4_addresses().is_empty() {
        for &(expected_ip, expected_plen) in tun.ipv4_addresses() {
            let found = iface.addresses.iter().any(|&(addr, plen)| {
                matches!(addr, IpAddr::V4(ip4) if ip4 == expected_ip && plen == expected_plen)
            });
            if !found {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "{platform} TUN interface {ifname} is missing configured IPv4 {expected_ip}/{expected_plen}"
                    ),
                ));
            }
            v4.push((expected_ip, expected_plen));
        }
    } else if tun.ipv6_addresses().is_empty() {
        for &(addr, plen) in &iface.addresses {
            if let IpAddr::V4(ip4) = addr
                && !ip4.is_link_local()
                && !ip4.is_loopback()
                && !v4.contains(&(ip4, plen))
            {
                v4.push((ip4, plen));
            }
        }
    }

    let mut v6 = Vec::new();
    if !tun.ipv6_addresses().is_empty() {
        for &(expected_ip, expected_plen) in tun.ipv6_addresses() {
            let found = iface.addresses.iter().any(|&(addr, plen)| {
                matches!(addr, IpAddr::V6(ip6) if ip6 == expected_ip && plen == expected_plen)
            });
            if !found {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "{platform} TUN interface {ifname} is missing configured IPv6 {expected_ip}/{expected_plen}"
                    ),
                ));
            }
            v6.push((expected_ip, expected_plen));
        }
    } else if tun.ipv4_addresses().is_empty() {
        for &(addr, plen) in &iface.addresses {
            if let IpAddr::V6(ip6) = addr
                && !ip6.is_unicast_link_local()
                && !ip6.is_loopback()
                && !v6.contains(&(ip6, plen))
            {
                v6.push((ip6, plen));
            }
        }
    }

    if v4.is_empty() && v6.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("{platform} TUN interface {ifname} has no usable IPv4 or IPv6 address"),
        ));
    }
    if v4.len() + v6.len() > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{platform} TUN interface {ifname} has {} addresses (> 8 limit)",
                v4.len() + v6.len()
            ),
        ));
    }

    for &(ip4, plen4) in &v4 {
        if fake_ip_v4
            .iter()
            .any(|&(fk_ip, fk_len)| v4_cidrs_overlap(ip4, plen4, fk_ip, fk_len))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{platform} TUN IPv4 prefix {ip4}/{plen4} overlaps configured DNS fakeIp.ipv4Range"
                ),
            ));
        }
    }
    for &(ip6, plen6) in &v6 {
        if fake_ip_v6
            .iter()
            .any(|&(fk_ip, fk_len)| v6_cidrs_overlap(ip6, plen6, fk_ip, fk_len))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{platform} TUN IPv6 prefix {ip6}/{plen6} overlaps configured DNS fakeIp.ipv6Range"
                ),
            ));
        }
    }

    let actual_mtu = match iface.mtu {
        Some(raw_mtu) => {
            let iface_mtu = u16::try_from(raw_mtu).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{platform} TUN interface {ifname} MTU {raw_mtu} overflows u16"),
                )
            })?;
            if iface_mtu < 576 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{platform} TUN interface {ifname} MTU {iface_mtu} < 576"),
                ));
            }
            if tun.mtu_explicit() {
                if iface_mtu != tun.mtu() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{platform} TUN interface {ifname} MTU {iface_mtu} does not match configured MTU {}",
                            tun.mtu()
                        ),
                    ));
                }
                tun.mtu()
            } else {
                iface_mtu
            }
        }
        None if require_mtu => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{platform} TUN interface {ifname} MTU could not be queried"),
            ));
        }
        None => tun.mtu(),
    };
    if !v6.is_empty() && actual_mtu < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{platform} TUN interface {ifname} MTU {actual_mtu} < 1280 with IPv6"),
        ));
    }

    Ok((v4, v6, actual_mtu))
}

/// Detects duplicate underlying TUN devices across multiple TUN inbounds using both
/// resolved `(netns, actual_ifname)` and safe `MetadataExt` `(netns, dev, ino)` identity.
#[derive(Clone, Debug, Default)]
pub struct TunDuplicateDeviceTracker {
    seen_ifnames: BTreeSet<(Option<String>, String)>,
    seen_dev_inos: BTreeSet<(Option<String>, u64, u64)>,
}

impl TunDuplicateDeviceTracker {
    /// Registers one resolved TUN device and rejects duplicates across TUN inbounds.
    ///
    /// # Errors
    /// Returns `AlreadyExists` when another TUN inbound in the same namespace resolves to the
    /// same kernel interface name or underlying `(st_dev, st_ino)` file identity.
    pub fn register(
        &mut self,
        platform: &str,
        netns: Option<&str>,
        actual_ifname: &str,
        dev_ino: Option<(u64, u64)>,
    ) -> io::Result<()> {
        let ns_key = netns.map(str::to_owned);
        let name = (ns_key.clone(), actual_ifname.to_owned());
        if self.seen_ifnames.contains(&name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{platform} TUN underlying interface {actual_ifname:?} is duplicated across multiple TUN inbounds"
                ),
            ));
        }
        if let Some((dev, ino)) = dev_ino
            && (dev != 0 || ino != 0)
            && !self.seen_dev_inos.insert((ns_key, dev, ino))
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{platform} TUN underlying file descriptor (dev={dev}, ino={ino}) is duplicated across multiple TUN inbounds"
                ),
            ));
        }
        self.seen_ifnames.insert(name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    fn parse_tun(platform: TunHostPlatform, settings: &serde_json::Value) -> NativeTunPlan {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-test", "protocol": "tun", "settings": settings}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        parse_native_config_json_for_platform(&cfg.to_string(), None, platform)
            .unwrap()
            .tun()
            .unwrap()
            .clone()
    }

    #[test]
    fn darwin_fd_packet_information_auto_detect_and_ifname_verify() {
        // Explicit settings always win over detection.
        assert_eq!(
            resolve_darwin_fd_pi_flavor(Some(true), None),
            PiHeaderFlavor::Darwin
        );
        assert_eq!(
            resolve_darwin_fd_pi_flavor(Some(false), Some("utun7")),
            PiHeaderFlavor::None
        );
        // Omitted packetInformation auto-detects from UTUN_OPT_IFNAME result.
        assert_eq!(
            resolve_darwin_fd_pi_flavor(None, Some("utun7")),
            PiHeaderFlavor::Darwin
        );
        assert_eq!(
            resolve_darwin_fd_pi_flavor(None, None),
            PiHeaderFlavor::None
        );

        // interfaceName match vs mismatch against UTUN_OPT_IFNAME / TUNGIFNAME / TUNGETIFF.
        verify_fd_ifname("Darwin", None, "utun7").unwrap();
        verify_fd_ifname("Darwin", Some("utun7"), "utun7").unwrap();
        let err = verify_fd_ifname("Darwin", Some("utun3"), "utun7").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("utun3"));
        assert!(err.to_string().contains("utun7"));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies IFF_UP, configured addresses, effectivePrefixes readback, FakeIP overlap, and MTU checks across positive and negative cases"
    )]
    fn existing_tun_readback_verifies_iff_up_addresses_mtu_fake_ip_and_effective_prefixes() {
        // 1. Omitted address on Darwin/FreeBSD fileDescriptor reads back effectivePrefixes (excluding link-local/loopback).
        let fd_omit = parse_tun(
            TunHostPlatform::MacOs,
            &serde_json::json!({"fileDescriptor": 7}),
        );
        let iface_up = ObservedTunInterface {
            name: "utun7",
            is_up: true,
            mtu: Some(1420),
            addresses: vec![
                (IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), 16), // link-local ignored
                (IpAddr::V4(Ipv4Addr::LOCALHOST), 8),            // loopback ignored
                (IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 30),
                (IpAddr::V6("fe80::1".parse().unwrap()), 64), // link-local ignored
                (IpAddr::V6("fd00:19::1".parse().unwrap()), 126),
            ],
        };
        let (v4, v6, mtu) = verify_and_readback_existing_tun_interface(
            "Darwin",
            Some(&iface_up),
            "utun7",
            &fd_omit,
            &[],
            &[],
            false,
        )
        .unwrap();
        assert_eq!(v4, vec![(Ipv4Addr::new(172, 19, 0, 1), 30)]);
        assert_eq!(v6, vec![("fd00:19::1".parse().unwrap(), 126)]);
        assert_eq!(mtu, 1420);

        // 2. Negative: interface not UP rejected (NotConnected).
        let mut iface_down = iface_up.clone();
        iface_down.is_up = false;
        let err_down = verify_and_readback_existing_tun_interface(
            "FreeBSD",
            Some(&iface_down),
            "tun0",
            &fd_omit,
            &[],
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(err_down.kind(), io::ErrorKind::NotConnected);

        // 3. Negative: configured address missing on kernel interface rejected (AddrNotAvailable).
        let fd_explicit = parse_tun(
            TunHostPlatform::FreeBsd,
            &serde_json::json!({
                "interfaceName": "tun0",
                "externalDevice": true,
                "address": ["172.19.9.1/30"],
                "mtu": 1420
            }),
        );
        let err_addr = verify_and_readback_existing_tun_interface(
            "FreeBSD",
            Some(&iface_up),
            "tun0",
            &fd_explicit,
            &[],
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(err_addr.kind(), io::ErrorKind::AddrNotAvailable);

        // 4. Negative: explicit MTU mismatch rejected (InvalidInput).
        let fd_mtu_mismatch = parse_tun(
            TunHostPlatform::FreeBsd,
            &serde_json::json!({
                "interfaceName": "tun0",
                "externalDevice": true,
                "address": ["172.19.0.1/30"],
                "mtu": 1500
            }),
        );
        let err_mtu = verify_and_readback_existing_tun_interface(
            "FreeBSD",
            Some(&iface_up),
            "tun0",
            &fd_mtu_mismatch,
            &[],
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(err_mtu.kind(), io::ErrorKind::InvalidInput);
        assert!(err_mtu.to_string().contains("MTU 1420"));

        // 5. Negative: read-back effectivePrefix overlapping FakeIP rejected.
        let err_fk = verify_and_readback_existing_tun_interface(
            "Darwin",
            Some(&iface_up),
            "utun7",
            &fd_omit,
            &[(Ipv4Addr::new(172, 19, 0, 0), 16)],
            &[],
            false,
        )
        .unwrap_err();
        assert_eq!(err_fk.kind(), io::ErrorKind::InvalidInput);
        assert!(err_fk.to_string().contains("fakeIp"));

        // 6. Negative: IPv6 present with kernel MTU < 1280 rejected.
        let mut iface_small_mtu = iface_up;
        iface_small_mtu.mtu = Some(1200);
        let err_v6_mtu = verify_and_readback_existing_tun_interface(
            "FreeBSD",
            Some(&iface_small_mtu),
            "tun0",
            &fd_omit,
            &[],
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(err_v6_mtu.kind(), io::ErrorKind::InvalidInput);
        assert!(err_v6_mtu.to_string().contains("< 1280"));
    }

    #[test]
    fn duplicate_device_tracker_checks_interface_name_and_device_inode_pair() {
        let mut tracker = TunDuplicateDeviceTracker::default();
        // Linux `/dev/net/tun` char-device FDs omit `dev_ino` (`None`) so distinct TUN interfaces
        // in the same netns (`tun0` + `tun1`) succeed while duplicate kernel `actual_ifname` fails.
        tracker.register("Linux", None, "tun0", None).unwrap();
        tracker.register("Linux", None, "tun1", None).unwrap();
        // Different namespace may reuse same ifname, but same namespace cannot.
        tracker
            .register("Linux", Some("ns1"), "tun0", None)
            .unwrap();
        let dup_ifname = tracker
            .register("Linux", None, "tun0", None)
            .unwrap_err();
        assert_eq!(dup_ifname.kind(), io::ErrorKind::AlreadyExists);
        assert!(dup_ifname.to_string().contains("is duplicated across multiple TUN inbounds"));

        // Non-char-device FDs (e.g. Darwin utun sockets / non-chr FDs) reject duplicate `(dev, ino)`
        // via dup()'d FD even if label differed.
        tracker
            .register("Darwin", None, "utun7", Some((10, 1001)))
            .unwrap();
        let dup_dev_ino = tracker
            .register("Darwin", None, "utun-alias", Some((10, 1001)))
            .unwrap_err();
        assert_eq!(dup_dev_ino.kind(), io::ErrorKind::AlreadyExists);
        assert!(dup_dev_ino.to_string().contains("is duplicated across multiple TUN inbounds"));
        tracker
            .register("Darwin", None, "utun-alias", Some((10, 1002)))
            .expect("a rejected duplicate must not reserve an interface name");
    }
}
