// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! WireGuard Cryptokey Routing (`allowedIps`) radix tables.
//!
//! Implements a compressed binary Patricia radix trie over IPv4 (32-bit MSB)
//! and IPv6 (128-bit MSB) prefixes. Supports longest-prefix match (LPM) across
//! overlapping parent/child CIDRs while rejecting exact normalized CIDR
//! collisions between distinct peers on the same endpoint.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Compact canonical CIDR value (`network & mask`, `prefix_len`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum WgCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl WgCidr {
    /// Normalizes `(ip, prefix_len)` by masking host bits.
    ///
    /// # Errors
    /// Returns an error if `prefix` exceeds 32 for IPv4 or 128 for IPv6.
    pub fn from_ip_prefix(ip: IpAddr, prefix: u8) -> Result<Self, String> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 prefix /{prefix} exceeds 32"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - u32::from(prefix))
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 prefix /{prefix} exceeds 128"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - u32::from(prefix))
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                })
            }
        }
    }

    #[must_use]
    pub const fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix as u32)
                };
                (u32::from_be_bytes(v4.octets()) & mask) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix as u32)
                };
                (u128::from_be_bytes(v6.octets()) & mask) == network
            }
            _ => false,
        }
    }

    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    #[must_use]
    pub fn display_string(&self) -> String {
        match *self {
            Self::V4 { network, prefix } => format!("{}/{prefix}", Ipv4Addr::from(network)),
            Self::V6 { network, prefix } => format!("{}/{prefix}", Ipv6Addr::from(network)),
        }
    }
}

#[derive(Clone, Debug)]
struct RadixNode {
    bits: u128,
    prefix: u8,
    peer_id: Option<u32>,
    left: Option<Box<RadixNode>>,
    right: Option<Box<RadixNode>>,
}

impl RadixNode {
    const fn leaf(bits: u128, prefix: u8, peer_id: Option<u32>) -> Self {
        Self {
            bits,
            prefix,
            peer_id,
            left: None,
            right: None,
        }
    }

    fn child(&self, is_right: bool) -> Option<&Self> {
        if is_right {
            self.right.as_deref()
        } else {
            self.left.as_deref()
        }
    }

    fn child_mut(&mut self, is_right: bool) -> &mut Option<Box<Self>> {
        if is_right {
            &mut self.right
        } else {
            &mut self.left
        }
    }
}

/// Cryptokey Routing table mapping IPv4 and IPv6 addresses to `peer_id` via LPM.
#[derive(Clone, Debug, Default)]
pub struct AllowedIpsTable {
    v4_root: Option<Box<RadixNode>>,
    v6_root: Option<Box<RadixNode>>,
}

impl AllowedIpsTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts one normalized CIDR for `peer_id`, rejecting exact normalized
    /// collisions owned by any different peer.
    ///
    /// # Errors
    /// Returns an error if a different peer already claims the exact normalized CIDR.
    pub fn insert_cidr(&mut self, cidr: WgCidr, peer_id: u32) -> Result<(), String> {
        match cidr {
            WgCidr::V4 { network, prefix } => insert_patricia(
                &mut self.v4_root,
                u128::from(network) << 96,
                prefix,
                peer_id,
                &cidr,
            ),
            WgCidr::V6 { network, prefix } => {
                insert_patricia(&mut self.v6_root, network, prefix, peer_id, &cidr)
            }
        }
    }

    /// Inserts all CIDRs for a peer, normalizing and deduplicating within that peer.
    ///
    /// # Errors
    /// Returns an error on cross-peer exact CIDR collision (rolling back this peer's partial inserts).
    pub fn insert_peer_cidrs(
        &mut self,
        peer_id: u32,
        cidrs: &[WgCidr],
    ) -> Result<Vec<WgCidr>, String> {
        let mut unique = BTreeSet::new();
        for &cidr in cidrs {
            unique.insert(cidr);
        }
        let ordered: Vec<WgCidr> = unique.into_iter().collect();
        for &cidr in &ordered {
            if let Err(err) = self.insert_cidr(cidr, peer_id) {
                self.remove_peer(peer_id);
                return Err(err);
            }
        }
        Ok(ordered)
    }

    /// Looks up the peer owning the longest matching prefix for `ip`.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(v4) => lookup_patricia(
                self.v4_root.as_deref(),
                u128::from(u32::from_be_bytes(v4.octets())) << 96,
            ),
            IpAddr::V6(v6) => lookup_patricia(
                self.v6_root.as_deref(),
                u128::from_be_bytes(v6.octets()),
            ),
        }
    }

    /// Returns `true` iff WireGuard Cryptokey Routing authorizes `peer_id` to send `src_ip`.
    #[must_use]
    pub fn allows_source(&self, peer_id: u32, src_ip: IpAddr) -> bool {
        self.lookup(src_ip) == Some(peer_id)
    }

    /// Removes all CIDR entries belonging to `peer_id` without disturbing other peers' routes.
    pub fn remove_peer(&mut self, peer_id: u32) {
        remove_peer_patricia(&mut self.v4_root, peer_id);
        remove_peer_patricia(&mut self.v6_root, peer_id);
    }
}

#[inline]
const fn mask_top_u128(bits: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        bits
    } else {
        bits & (!0u128 << (128 - prefix as u32))
    }
}

#[inline]
const fn bit_is_one_at_msb(bits: u128, pos: u8) -> bool {
    pos < 128 && ((bits >> (127 - pos)) & 1) != 0
}

fn insert_patricia(
    slot: &mut Option<Box<RadixNode>>,
    bits: u128,
    prefix: u8,
    peer_id: u32,
    cidr: &WgCidr,
) -> Result<(), String> {
    enum Step {
        InsertEmpty,
        SameNode,
        Descend(bool),
        PrependParent,
        SplitAt(u8),
    }

    let mut cursor = slot;
    loop {
        let action = match cursor.as_deref() {
            None => Step::InsertEmpty,
            Some(existing) => {
                let common = u8::try_from((existing.bits ^ bits).leading_zeros()).unwrap_or(128);
                let lcp = common.min(existing.prefix).min(prefix);
                if lcp == existing.prefix && lcp == prefix {
                    if let Some(owner) = existing.peer_id
                        && owner != peer_id
                    {
                        return Err(format!(
                            "duplicate allowedIps CIDR {} across distinct WireGuard peers",
                            cidr.display_string()
                        ));
                    }
                    Step::SameNode
                } else if lcp == existing.prefix {
                    Step::Descend(bit_is_one_at_msb(bits, existing.prefix))
                } else if lcp == prefix {
                    Step::PrependParent
                } else {
                    Step::SplitAt(lcp)
                }
            }
        };

        match action {
            Step::InsertEmpty => {
                *cursor = Some(Box::new(RadixNode::leaf(bits, prefix, Some(peer_id))));
                return Ok(());
            }
            Step::SameNode => {
                let Some(node) = cursor.as_mut() else {
                    return Err("radix node unexpectedly absent".to_owned());
                };
                node.peer_id = Some(peer_id);
                return Ok(());
            }
            Step::Descend(branch) => {
                let Some(node) = cursor.as_mut() else {
                    return Err("radix node unexpectedly absent".to_owned());
                };
                cursor = node.child_mut(branch);
            }
            Step::PrependParent => {
                let Some(old) = cursor.take() else {
                    return Err("radix node unexpectedly absent".to_owned());
                };
                let branch = bit_is_one_at_msb(old.bits, prefix);
                let mut new_parent = Box::new(RadixNode::leaf(bits, prefix, Some(peer_id)));
                *new_parent.child_mut(branch) = Some(old);
                *cursor = Some(new_parent);
                return Ok(());
            }
            Step::SplitAt(lcp) => {
                let Some(old) = cursor.take() else {
                    return Err("radix node unexpectedly absent".to_owned());
                };
                let old_branch = bit_is_one_at_msb(old.bits, lcp);
                let new_branch = bit_is_one_at_msb(bits, lcp);
                debug_assert_ne!(old_branch, new_branch);
                let mut split = Box::new(RadixNode::leaf(mask_top_u128(bits, lcp), lcp, None));
                *split.child_mut(old_branch) = Some(old);
                *split.child_mut(new_branch) =
                    Some(Box::new(RadixNode::leaf(bits, prefix, Some(peer_id))));
                *cursor = Some(split);
                return Ok(());
            }
        }
    }
}

fn lookup_patricia(mut node: Option<&RadixNode>, ip_bits: u128) -> Option<u32> {
    let mut best = None;
    while let Some(cur) = node {
        let common = u8::try_from((cur.bits ^ ip_bits).leading_zeros()).unwrap_or(128);
        if common < cur.prefix {
            break;
        }
        if cur.peer_id.is_some() {
            best = cur.peer_id;
        }
        if cur.prefix >= 128 {
            break;
        }
        let branch = bit_is_one_at_msb(ip_bits, cur.prefix);
        node = cur.child(branch);
    }
    best
}

fn remove_peer_patricia(slot: &mut Option<Box<RadixNode>>, peer_id: u32) {
    let Some(node) = slot.as_mut() else {
        return;
    };
    if node.peer_id == Some(peer_id) {
        node.peer_id = None;
    }
    remove_peer_patricia(&mut node.left, peer_id);
    remove_peer_patricia(&mut node.right, peer_id);

    if node.peer_id.is_none() {
        let has_left = node.left.is_some();
        let has_right = node.right.is_some();
        if !has_left && !has_right {
            *slot = None;
        } else if has_left && !has_right {
            *slot = node.left.take();
        } else if !has_left && has_right {
            *slot = node.right.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> WgCidr {
        WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix).expect("valid v4 cidr")
    }

    fn cidr6(s: &str, prefix: u8) -> WgCidr {
        WgCidr::from_ip_prefix(IpAddr::V6(s.parse().expect("v6")), prefix).expect("valid v6 cidr")
    }

    #[test]
    fn lpm_parent_child_coexists_and_exact_collision_rejected() {
        let mut table = AllowedIpsTable::new();
        table.insert_cidr(cidr4(0, 0, 0, 0, 0), 1).expect("default route peer 1");
        table
            .insert_cidr(cidr4(10, 10, 0, 123, 16), 2)
            .expect("subnet peer 2");
        table
            .insert_cidr(cidr4(10, 10, 5, 1, 32), 3)
            .expect("host route peer 3");

        assert_eq!(table.lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), Some(1));
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5))),
            Some(2)
        );
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 5, 1))),
            Some(3)
        );
        assert!(table.allows_source(3, IpAddr::V4(Ipv4Addr::new(10, 10, 5, 1))));
        assert!(!table.allows_source(1, IpAddr::V4(Ipv4Addr::new(10, 10, 5, 1))));

        // Exact collision on normalized `10.10.0.0/16` against another peer must error.
        let dup = table.insert_cidr(cidr4(10, 10, 99, 99, 16), 4);
        assert!(dup.is_err());

        // Same peer re-inserting own normalized CIDR is idempotent.
        table.insert_cidr(cidr4(10, 10, 9, 9, 16), 2).expect("idempotent");

        table.remove_peer(2);
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5))),
            Some(1)
        );
        assert_eq!(
            table.lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 5, 1))),
            Some(3)
        );
    }

    #[test]
    fn ipv6_lpm_and_anti_spoofing() {
        let mut table = AllowedIpsTable::new();
        table.insert_cidr(cidr6("::", 0), 10).expect("v6 default");
        table
            .insert_cidr(cidr6("fd00:2::", 64), 20)
            .expect("v6 subnet");
        assert_eq!(
            table.lookup("fd00:1::1".parse().expect("ip")),
            Some(10)
        );
        assert_eq!(
            table.lookup("fd00:2::55".parse().expect("ip")),
            Some(20)
        );
        assert!(!table.allows_source(10, "fd00:2::55".parse().expect("ip")));
        assert!(table.insert_cidr(cidr6("fd00:2::1", 64), 30).is_err());
    }
}
