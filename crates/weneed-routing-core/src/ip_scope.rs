// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[path = "iana_tables.rs"]
mod iana;

pub(crate) fn ipv4_global(address: Ipv4Addr) -> bool {
    let address = u32::from(address);
    iana::IPV4
        .iter()
        .find_map(|&(prefix, length, global)| {
            (length == 0 || (address ^ prefix) >> (32 - length) == 0).then_some(global)
        })
        .unwrap_or(true)
}

fn ipv6_matches(address: u128, prefix: u128, length: u8) -> bool {
    length == 0 || (address ^ prefix) >> (128 - length) == 0
}

// These address spaces have a different interpretation from an explicit NSP.
const RESERVED_TRANSLATION_SPACES: [(Ipv6Addr, u8); 7] = [
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::UNSPECIFIED, 96),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// One explicitly configured RFC 6052 network-specific NAT64 prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Nat64Prefix {
    network: u128,
    length: u8,
}

impl Nat64Prefix {
    /// Builds a canonical prefix that is disjoint from other transition space.
    #[must_use]
    pub fn new(network: Ipv6Addr, length: u8) -> Option<Self> {
        if !matches!(length, 32 | 40 | 48 | 56 | 64 | 96)
            || (length == 96 && network.octets()[8] != 0)
        {
            return None;
        }
        let network = u128::from(network);
        let host_bits = 128 - length;
        if network >> host_bits << host_bits != network
            || RESERVED_TRANSLATION_SPACES.iter().any(|&(reserved, bits)| {
                ipv6_matches(network, u128::from(reserved), bits.min(length))
            })
        {
            return None;
        }
        Some(Self { network, length })
    }

    /// Whether two configured translation spaces intersect in either direction.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        ipv6_matches(self.network, other.network, self.length.min(other.length))
    }

    pub(crate) fn contains(self, address: Ipv6Addr) -> bool {
        ipv6_matches(u128::from(address), self.network, self.length)
    }

    pub(crate) fn decode(self, address: Ipv6Addr) -> Option<Ipv4Addr> {
        let address = address.octets();
        if address[8] != 0 {
            return None;
        }
        if self.length == 96 {
            return Some(Ipv4Addr::new(
                address[12],
                address[13],
                address[14],
                address[15],
            ));
        }
        let prefix_bytes = usize::from(self.length / 8);
        let before_reserved = 8_usize.checked_sub(prefix_bytes)?;
        let end = 9_usize.checked_add(4_usize.checked_sub(before_reserved)?)?;
        if address
            .get(end..)
            .is_none_or(|tail| tail.iter().any(|byte| *byte != 0))
        {
            return None;
        }
        let mut ipv4 = [0; 4];
        ipv4.get_mut(..before_reserved)?
            .copy_from_slice(address.get(prefix_bytes..8)?);
        ipv4.get_mut(before_reserved..)?
            .copy_from_slice(address.get(9..end)?);
        Some(Ipv4Addr::from(ipv4))
    }
}

fn last_ipv4(address: Ipv6Addr) -> Ipv4Addr {
    let bytes = address.octets();
    Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])
}

/// Whether the frozen IANA registry and native transition-prefix rules
/// classify an address as non-global.
#[must_use]
pub fn is_non_global(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => !ipv4_global(address),
        IpAddr::V6(address) => {
            let [first, second, third, fourth, fifth, sixth, ..] = address.segments();
            if [first, second, third, fourth, fifth, sixth] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return !ipv4_global(last_ipv4(address));
            }
            let bits = u128::from(address);
            let (global_prefix, length) = iana::IPV6_UNICAST;
            !iana::IPV6
                .iter()
                .find_map(|&(prefix, length, global)| {
                    ipv6_matches(bits, prefix, length).then_some(global)
                })
                .unwrap_or_else(|| ipv6_matches(bits, global_prefix, length))
        }
    }
}

/// Whether a final dial candidate is non-global, including embedded endpoints
/// used by 6to4, Teredo and IP4P.
#[must_use]
pub fn is_non_global_egress(address: IpAddr) -> bool {
    if is_non_global(address) {
        return true;
    }
    let IpAddr::V6(address) = address.to_canonical() else {
        return false;
    };
    let bytes = address.octets();
    match address.segments()[..2] {
        [0x2002, _] => !ipv4_global(Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5])),
        [0x2001, 0] => {
            let server = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            let client = Ipv4Addr::from(!u32::from(last_ipv4(address)));
            !ipv4_global(server)
                || !ipv4_global(client)
                || (bytes[4..10] == [0; 6] && !ipv4_global(last_ipv4(address)))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_nat64_decodes_all_six_rfc_6052_layouts() {
        for (network, length, address) in [
            ("2001:db8::", 32, "2001:db8:c000:221::"),
            ("2001:db8:100::", 40, "2001:db8:1c0:2:21::"),
            ("2001:db8:122::", 48, "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::", 56, "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::", 64, "2001:db8:122:344:c0:2:2100::"),
            ("2001:db8:122:344::", 96, "2001:db8:122:344::192.0.2.33"),
        ] {
            let prefix = Nat64Prefix::new(network.parse().unwrap(), length).unwrap();
            let address: Ipv6Addr = address.parse().unwrap();
            assert!(prefix.contains(address));
            assert_eq!(prefix.decode(address), Some(Ipv4Addr::new(192, 0, 2, 33)));
            if length != 96 {
                let mut malformed = address.octets();
                malformed[8] = 1;
                assert_eq!(prefix.decode(malformed.into()), None);
                let mut malformed = address.octets();
                malformed[15] = 1;
                assert_eq!(prefix.decode(malformed.into()), None);
            }
        }
        for (network, length) in [
            ("64:ff9b::", 32),
            ("64:ff9b::", 96),
            ("2002:1::", 32),
            ("2001::", 32),
            ("2001::3:0:0", 96),
            ("::", 32),
            ("::ffff:0:0", 96),
            ("fe80::", 64),
            ("ff05::", 96),
            ("fd34::1", 96),
            ("fd34::1200:0:0:0", 96),
            ("fd34:2::", 80),
        ] {
            assert!(
                Nat64Prefix::new(network.parse().unwrap(), length).is_none(),
                "{network}/{length}"
            );
        }
        let outer = Nat64Prefix::new("fd34::".parse().unwrap(), 32).unwrap();
        let inner = Nat64Prefix::new("fd34:0:1::".parse().unwrap(), 48).unwrap();
        assert!(outer.overlaps(inner) && inner.overlaps(outer));
    }

    #[test]
    fn native_ip_scope_longest_prefix_and_transition_examples() {
        for (text, non_global, egress_non_global) in [
            ("8.8.8.8", false, false),
            ("192.0.0.8", true, true),
            ("192.0.0.9", false, false),
            ("192.88.99.2", true, true),
            ("224.0.0.1", true, true),
            ("::ffff:127.0.0.1", true, true),
            ("::127.0.0.1", true, true),
            ("64:ff9b::8.8.8.8", false, false),
            ("64:ff9b::169.254.169.254", true, true),
            ("64:ff9b:1::8.8.8.8", true, true),
            ("5f00::1", true, true),
            ("2001:1::3", false, false),
            ("2001:2::1", true, true),
            ("2002:7f00:1::", false, true),
            ("2001::7f00:1:0:0:f7f7:f7f7", false, true),
            ("2001::808:808:0:0:80ff:fffe", false, true),
            ("2001::0:0:0:0:7f00:1", false, true),
        ] {
            let address = text.parse().unwrap();
            assert_eq!(is_non_global(address), non_global, "{text}");
            assert_eq!(is_non_global_egress(address), egress_non_global, "{text}");
        }
    }
}
