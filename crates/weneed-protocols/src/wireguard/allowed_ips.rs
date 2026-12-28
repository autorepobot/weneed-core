// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! WireGuard Cryptokey Routing (`allowedIps`) radix tables.
//!
//! Implements a compressed binary Patricia radix trie over IPv4 (32-bit MSB)
//! and IPv6 (128-bit MSB) prefixes. Supports longest-prefix match (LPM) across
//! overlapping parent/child CIDRs while rejecting exact normalized CIDR
//! collisions between distinct peers on the same endpoint.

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

    // Callers may also construct the public enum directly. Validate lengths
    // and mask host bits before comparing ownership or allocating nodes.
    fn canonical(self) -> Result<Self, String> {
        match self {
            Self::V4 { network, prefix } => {
                Self::from_ip_prefix(IpAddr::V4(Ipv4Addr::from(network.to_be_bytes())), prefix)
            }
            Self::V6 { network, prefix } => {
                Self::from_ip_prefix(IpAddr::V6(Ipv6Addr::from(network.to_be_bytes())), prefix)
            }
        }
    }

    fn radix_key(self) -> (u128, u32) {
        match self {
            Self::V4 { network, prefix } => (u128::from(network) << 96, u32::from(prefix)),
            Self::V6 { network, prefix } => (network, u32::from(prefix)),
        }
    }

    /// Compare only the shared prefix, even for directly constructed values.
    /// A prefix longer than the address width can never match.
    #[must_use]
    pub const fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                (v4.to_bits() ^ network).leading_zeros() >= prefix as u32
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                (v6.to_bits() ^ network).leading_zeros() >= prefix as u32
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
    prefix: u32,
    peer_id: Option<u32>,
    left: Option<Box<RadixNode>>,
    right: Option<Box<RadixNode>>,
}

impl RadixNode {
    const fn leaf(bits: u128, prefix: u32, peer_id: Option<u32>) -> Self {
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

    /// Inserts one CIDR after checking its length, masking host bits and
    /// rejecting an exact prefix already owned by a different peer.
    ///
    /// # Errors
    /// Returns an error for an invalid length or conflicting owner.
    pub fn insert_cidr(&mut self, cidr: WgCidr, peer_id: u32) -> Result<(), String> {
        let checked = self.checked_prefix(cidr, peer_id)?;
        PreparedRoute::new(checked, peer_id).install(self);
        Ok(())
    }

    /// Adds a batch without removing any previously installed routes.
    ///
    /// # Errors
    /// An invalid prefix or a conflicting owner rejects the entire batch.
    pub fn insert_peer_cidrs(
        &mut self,
        peer_id: u32,
        cidrs: &[WgCidr],
    ) -> Result<Vec<WgCidr>, String> {
        let ordered = self.checked_batch(peer_id, cidrs)?;
        for &cidr in &ordered {
            PreparedRoute::new(cidr, peer_id).install(self);
        }
        Ok(ordered)
    }

    /// Exclusively borrow this table until the actor either abandons the
    /// proposed change or commits it after all other checks have succeeded.
    pub(super) fn prepare_replacement(
        &mut self,
        peer_id: u32,
        cidrs: &[WgCidr],
    ) -> Result<PeerReplacement<'_>, String> {
        if cidrs.is_empty() {
            return Err("WireGuard peer allowedIps cannot be empty".to_owned());
        }
        let checked = self.checked_batch(peer_id, cidrs)?;
        let mut routes = Vec::new();
        routes
            .try_reserve_exact(checked.len())
            .map_err(|_| "WireGuard route preparation failed".to_owned())?;
        routes.extend(
            checked
                .into_iter()
                .map(|cidr| PreparedRoute::new(cidr, peer_id)),
        );
        Ok(PeerReplacement {
            table: self,
            peer_id,
            routes,
        })
    }

    fn checked_batch(&self, peer_id: u32, cidrs: &[WgCidr]) -> Result<Vec<WgCidr>, String> {
        let mut ordered = Vec::new();
        ordered
            .try_reserve_exact(cidrs.len())
            .map_err(|_| "WireGuard route preparation failed".to_owned())?;
        for &cidr in cidrs {
            ordered.push(self.checked_prefix(cidr, peer_id)?);
        }
        ordered.sort_unstable();
        ordered.dedup();
        Ok(ordered)
    }

    fn checked_prefix(&self, cidr: WgCidr, peer_id: u32) -> Result<WgCidr, String> {
        let canonical = cidr.canonical()?;
        if self
            .exact_owner(canonical)
            .is_some_and(|owner| owner != peer_id)
        {
            return Err(format!(
                "duplicate allowedIps CIDR {} across distinct WireGuard peers",
                canonical.display_string()
            ));
        }
        Ok(canonical)
    }

    // A covering route or a more specific child can belong to another peer.
    // Only a node with the same prefix length participates in this check.
    fn exact_owner(&self, cidr: WgCidr) -> Option<u32> {
        let mut cursor = if cidr.is_ipv6() {
            self.v6_root.as_deref()
        } else {
            self.v4_root.as_deref()
        };
        let (bits, prefix) = cidr.radix_key();
        while let Some(node) = cursor {
            if node.prefix > prefix || (node.bits ^ bits).leading_zeros() < node.prefix {
                return None;
            }
            if node.prefix == prefix {
                return node.peer_id;
            }
            cursor = node.child(bit_is_one_at_msb(bits, node.prefix));
        }
        None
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
const fn mask_top_u128(bits: u128, prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        bits
    } else {
        bits & (!0u128 << (128 - prefix))
    }
}

#[inline]
const fn bit_is_one_at_msb(bits: u128, pos: u32) -> bool {
    pos < 128 && ((bits >> (127 - pos)) & 1) != 0
}

/// The exclusive borrow prevents changes to any prefix owner after validation.
/// Dropping this value leaves the live table untouched.
#[must_use = "commit the replacement or explicitly abandon it"]
pub(super) struct PeerReplacement<'a> {
    table: &'a mut AllowedIpsTable,
    peer_id: u32,
    routes: Vec<PreparedRoute>,
}

impl PeerReplacement<'_> {
    pub(super) fn commit(self) {
        self.table.remove_peer(self.peer_id);
        for route in self.routes {
            route.install(self.table);
        }
    }
}

// A Patricia insertion needs at most one route node and one branching
// node. Reserve both before replacing any part of the device's live table.
struct PreparedRoute {
    ipv6: bool,
    leaf: Box<RadixNode>,
    branch: Box<RadixNode>,
}

impl PreparedRoute {
    fn new(cidr: WgCidr, peer_id: u32) -> Self {
        let (bits, prefix) = cidr.radix_key();
        Self {
            ipv6: cidr.is_ipv6(),
            leaf: Box::new(RadixNode::leaf(bits, prefix, Some(peer_id))),
            branch: Box::new(RadixNode::leaf(0, 0, None)),
        }
    }

    // The caller has checked exact ownership. Each preceding insertion
    // belongs to this same peer, so it cannot invalidate that check.
    fn install(self, table: &mut AllowedIpsTable) {
        let Self {
            ipv6,
            leaf,
            mut branch,
        } = self;
        let mut cursor = if ipv6 {
            &mut table.v6_root
        } else {
            &mut table.v4_root
        };
        loop {
            let Some(node) = cursor else {
                *cursor = Some(leaf);
                return;
            };
            let common = (node.bits ^ leaf.bits)
                .leading_zeros()
                .min(node.prefix)
                .min(leaf.prefix);
            if common == node.prefix {
                if common == leaf.prefix {
                    node.peer_id = leaf.peer_id;
                    return;
                }
                let right = bit_is_one_at_msb(leaf.bits, common);
                cursor = node.child_mut(right);
                continue;
            }
            let old_side = bit_is_one_at_msb(node.bits, common);
            let parent = if common == leaf.prefix {
                leaf
            } else {
                // The first differing bit is exactly the branch point.
                branch.prefix = common;
                branch.bits = mask_top_u128(leaf.bits, common);
                *branch.child_mut(!old_side) = Some(leaf);
                branch
            };
            let previous = std::mem::replace(node, parent);
            *node.child_mut(old_side) = Some(previous);
            return;
        }
    }
}

fn lookup_patricia(mut node: Option<&RadixNode>, ip_bits: u128) -> Option<u32> {
    let mut best = None;
    while let Some(cur) = node {
        let common = (cur.bits ^ ip_bits).leading_zeros();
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
#[path = "allowed_ips/sequence_tests.rs"]
mod sequence_tests;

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
    fn direct_cidr_membership_rejects_out_of_range_prefixes() {
        for prefix in 33..=u8::MAX {
            let cidr = WgCidr::V4 { network: 0, prefix };
            assert!(!cidr.contains(Ipv4Addr::UNSPECIFIED.into()), "{cidr:?}");
        }
        for prefix in 129..=u8::MAX {
            let cidr = WgCidr::V6 { network: 0, prefix };
            assert!(!cidr.contains(Ipv6Addr::UNSPECIFIED.into()), "{cidr:?}");
        }
    }

    #[test]
    fn direct_cidr_membership_compares_only_the_requested_prefix() {
        let v4 = Ipv4Addr::new(192, 0, 2, 129);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 7, 0, 0, 0, 0, 3);
        for prefix in 0..=32 {
            let cidr = WgCidr::V4 {
                network: v4.to_bits(),
                prefix,
            };
            assert!(cidr.contains(v4.into()), "{cidr:?}");
            assert!(!cidr.contains(v6.into()));
            for bit in 0..32 {
                let other = Ipv4Addr::from_bits(v4.to_bits() ^ (1 << (31 - bit)));
                assert_eq!(
                    cidr.contains(other.into()),
                    bit >= prefix,
                    "{cidr:?} bit {bit}"
                );
            }
        }
        for prefix in 0..=128 {
            let cidr = WgCidr::V6 {
                network: v6.to_bits(),
                prefix,
            };
            assert!(cidr.contains(v6.into()), "{cidr:?}");
            assert!(!cidr.contains(v4.into()));
            for bit in 0..128 {
                let other = Ipv6Addr::from_bits(v6.to_bits() ^ (1 << (127 - bit)));
                assert_eq!(
                    cidr.contains(other.into()),
                    bit >= prefix,
                    "{cidr:?} bit {bit}"
                );
            }
        }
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

    #[test]
    fn a_conflicting_bulk_insert_preserves_preexisting_routes() {
        let prefix = |ip: &str, length| {
            WgCidr::from_ip_prefix(ip.parse().expect("fixture address"), length)
                .expect("valid prefix")
        };
        let mut table = AllowedIpsTable::new();
        let original = prefix("10.10.0.0", 16);
        let added = prefix("10.20.0.0", 16);
        let conflict = prefix("2001:db8::", 64);
        table.insert_cidr(original, 1).expect("initial peer");
        table.insert_cidr(conflict, 2).expect("other peer");
        assert!(table.insert_peer_cidrs(1, &[added, conflict]).is_err());
        assert_eq!(
            table.lookup("10.10.1.2".parse().expect("original")),
            Some(1)
        );
        assert_eq!(table.lookup("10.20.1.2".parse().expect("new")), None);
        assert_eq!(table.lookup("2001:db8::2".parse().expect("other")), Some(2));
    }

    #[test]
    fn bulk_routes_allow_parent_and_child_owners_and_deduplicate_same_owner() {
        let mut table = AllowedIpsTable::new();
        let parent = cidr4(10, 0, 0, 0, 8);
        let middle = cidr4(10, 1, 0, 0, 16);
        let child = cidr4(10, 1, 0, 9, 32);
        table
            .insert_peer_cidrs(1, &[parent, child])
            .expect("outer routes");
        let inserted = table
            .insert_peer_cidrs(2, &[middle, middle])
            .expect("intermediate route");
        assert_eq!(inserted, vec![middle]);
        table.insert_peer_cidrs(2, &[middle]).expect("same owner");
        assert_eq!(table.lookup("10.1.0.1".parse().expect("middle")), Some(2));
        assert_eq!(table.lookup("10.1.0.9".parse().expect("child")), Some(1));
    }
}
