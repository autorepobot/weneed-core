// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Condition, IpInterval};

type Range = (u128, u128);

const V4_MAX: u128 = u32::MAX as u128;
const MAPPED_START: u128 = 0xffff_u128 << 32;
const MAPPED_END: u128 = MAPPED_START | V4_MAX;

/// Summarized interval delta between two canonical IP sets for audit logs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IpSetDiffSummary {
    pub added_intervals: usize,
    pub removed_intervals: usize,
    pub added_sample: Box<[String]>,
    pub removed_sample: Box<[String]>,
}

impl fmt::Display for IpSetDiffSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "added={} [{}], removed={} [{}]",
            self.added_intervals,
            self.added_sample.join(", "),
            self.removed_intervals,
            self.removed_sample.join(", "),
        )
    }
}

/// Materialized, disjoint intervals over `IPv4 U (IPv6 \ ::ffff:0:0/96)`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IpSet {
    v4: Vec<Range>,
    v6: Vec<Range>,
}

impl IpSet {
    /// Compiles IP predicates, including Boolean operations, without using
    /// route metadata or resolving a name.
    #[must_use]
    pub fn from_condition(condition: &Condition) -> Option<Self> {
        match condition {
            Condition::TargetIp(intervals) => Some(intervals.iter().copied().collect()),
            Condition::Mmdb(selection) => crate::MmdbSelection::materialize(&[selection]).ok()?.pop(),
            Condition::Live(live) => Self::from_condition(live.snapshot_condition()?.as_ref()),
            Condition::Any(conditions) => {
                let mut result = Self::default();
                for condition in conditions {
                    if let Condition::TargetIp(intervals) = condition {
                        for interval in intervals {
                            result.push(*interval);
                        }
                    } else {
                        let member = Self::from_condition(condition)?;
                        result.v4.extend(member.v4);
                        result.v6.extend(member.v6);
                    }
                }
                result.normalize();
                Some(result)
            }
            Condition::All(conditions) => {
                let mut conditions = conditions.iter();
                let Some(first) = conditions.next() else {
                    return Some(Self::default().complement());
                };
                let mut result = Self::from_condition(first)?;
                for condition in conditions {
                    let member = Self::from_condition(condition)?;
                    result.v4 = intersect(&result.v4, &member.v4);
                    result.v6 = intersect(&result.v6, &member.v6);
                }
                Some(result)
            }
            Condition::Not(condition) => Some(Self::from_condition(condition)?.complement()),
            _ => None,
        }
    }

    /// Returns whether the canonical set contains zero addresses.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Reconstructs a canonical normalized `IpSet` from decoded interval endpoints.
    #[must_use]
    pub fn from_canonical_ranges(
        v4: impl IntoIterator<Item = (u32, u32)>,
        v6: impl IntoIterator<Item = (u128, u128)>,
    ) -> Self {
        let mut set = Self {
            v4: v4
                .into_iter()
                .filter(|(s, e)| s <= e)
                .map(|(s, e)| (u128::from(s), u128::from(e)))
                .collect(),
            v6: v6.into_iter().filter(|(s, e)| s <= e).collect(),
        };
        set.normalize();
        set
    }

    /// Returns the total number of disjoint canonical intervals.
    #[must_use]
    pub fn interval_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Returns the normalized IPv4 intervals `(start, end)`.
    #[must_use]
    pub fn v4_ranges(&self) -> &[Range] {
        &self.v4
    }

    /// Returns the normalized IPv6 intervals `(start, end)`, excluding `::ffff:0:0/96`.
    #[must_use]
    pub fn v6_ranges(&self) -> &[Range] {
        &self.v6
    }

    /// Tests an address using the canonical IPv4 or IPv6 identity.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        let (intervals, number) = match address.to_canonical() {
            IpAddr::V4(address) => (&self.v4, u128::from(u32::from(address))),
            IpAddr::V6(address) => (&self.v6, u128::from(address)),
        };
        let index = intervals.partition_point(|&(_, end)| end < number);
        intervals
            .get(index)
            .is_some_and(|&(start, _)| start <= number)
    }

    /// Checks whether `self` is a subset of `other` in canonical universe.
    #[must_use]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        ranges_subset(&self.v4, &other.v4) && ranges_subset(&self.v6, &other.v6)
    }

    /// Checks whether `self` contains all addresses in `required`.
    #[must_use]
    pub fn contains_all(&self, required: &Self) -> bool {
        required.is_subset_of(self)
    }

    /// Checks whether transitioning from `previous` to `self` removes any IP address (`previous \ self != empty`).
    #[must_use]
    pub fn shrinks_from(&self, previous: &Self) -> bool {
        !previous.is_subset_of(self)
    }

    /// Computes the set union `self U other`.
    #[must_use]
    pub fn union_with(&self, other: &Self) -> Self {
        let mut out = Self {
            v4: Vec::with_capacity(self.v4.len() + other.v4.len()),
            v6: Vec::with_capacity(self.v6.len() + other.v6.len()),
        };
        out.v4.extend_from_slice(&self.v4);
        out.v4.extend_from_slice(&other.v4);
        out.v6.extend_from_slice(&self.v6);
        out.v6.extend_from_slice(&other.v6);
        out.normalize();
        out
    }

    /// Computes the set difference `self \ other`.
    #[must_use]
    pub fn difference(&self, other: &Self) -> Self {
        Self {
            v4: diff_ranges(&self.v4, &other.v4),
            v6: diff_ranges(&self.v6, &other.v6),
        }
    }

    /// Builds a bounded audit summary comparing `previous` and `next`.
    #[must_use]
    pub fn diff_summary(previous: &Self, next: &Self) -> IpSetDiffSummary {
        let added = next.difference(previous);
        let removed = previous.difference(next);
        IpSetDiffSummary {
            added_intervals: added.interval_count(),
            removed_intervals: removed.interval_count(),
            added_sample: format_sample(&added, 8),
            removed_sample: format_sample(&removed, 8),
        }
    }

    /// Computes a collision-resistant SHA-256 digest of the canonical interval sets.
    #[must_use]
    pub fn canonical_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"WENEED-IPSET-CANONICAL-V1\0");
        hasher.update(&(self.v4.len() as u64).to_le_bytes());
        for &(start, end) in &self.v4 {
            hasher.update(&start.to_le_bytes());
            hasher.update(&end.to_le_bytes());
        }
        hasher.update(&(self.v6.len() as u64).to_le_bytes());
        for &(start, end) in &self.v6 {
            hasher.update(&start.to_le_bytes());
            hasher.update(&end.to_le_bytes());
        }
        hasher.finish()
    }

    /// Checks whether the union covers all canonical addresses in either family.
    #[must_use]
    pub fn covers_address_family<'a>(sets: impl IntoIterator<Item = &'a Self>) -> bool {
        let mut union = Self::default();
        for set in sets {
            union.v4.extend_from_slice(&set.v4);
            union.v6.extend_from_slice(&set.v6);
        }
        union.normalize();
        union.v4.as_slice() == [(0, V4_MAX)]
            || union.v6.as_slice() == [(0, MAPPED_START - 1), (MAPPED_END + 1, u128::MAX)]
    }

    fn complement(&self) -> Self {
        let mut complemented = Self {
            v4: complement(&self.v4, V4_MAX),
            v6: complement(&self.v6, u128::MAX),
        };
        complemented.normalize();
        complemented
    }

    fn normalize(&mut self) {
        normalize(&mut self.v4);
        exclude_mapped_v6(&mut self.v6);
        normalize(&mut self.v6);
    }

    fn push(&mut self, interval: IpInterval) {
        match interval.bounds() {
            (IpAddr::V4(start), IpAddr::V4(end)) => self
                .v4
                .push((u128::from(u32::from(start)), u128::from(u32::from(end)))),
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                self.v6.push((u128::from(start), u128::from(end)));
            }
            _ => unreachable!("IP intervals use one address family"),
        }
    }
}

impl FromIterator<IpInterval> for IpSet {
    fn from_iter<T: IntoIterator<Item = IpInterval>>(intervals: T) -> Self {
        let mut set = Self::default();
        for interval in intervals {
            set.push(interval);
        }
        set.normalize();
        set
    }
}

fn exclude_mapped_v6(intervals: &mut Vec<Range>) {
    let mut index = 0;
    while let Some(slot) = intervals.get_mut(index) {
        let (start, end) = *slot;
        if end < MAPPED_START || start > MAPPED_END {
            index += 1;
            continue;
        }
        match (start < MAPPED_START, end > MAPPED_END) {
            (true, true) => {
                *slot = (start, MAPPED_START - 1);
                intervals.insert(index + 1, (MAPPED_END + 1, end));
                index += 2;
            }
            (true, false) => {
                *slot = (start, MAPPED_START - 1);
                index += 1;
            }
            (false, true) => {
                *slot = (MAPPED_END + 1, end);
                index += 1;
            }
            (false, false) => {
                intervals.swap_remove(index);
            }
        }
    }
}

fn normalize(intervals: &mut Vec<Range>) {
    intervals.sort_unstable();
    let mut length = 0_usize;
    for index in 0..intervals.len() {
        let Some(&(start, end)) = intervals.get(index) else {
            break;
        };
        if let Some(previous) = length.checked_sub(1).and_then(|prev| intervals.get_mut(prev))
            && start <= previous.1.saturating_add(1)
        {
            previous.1 = previous.1.max(end);
        } else {
            if let Some(slot) = intervals.get_mut(length) {
                *slot = (start, end);
            }
            length += 1;
        }
    }
    intervals.truncate(length);
}

fn intersect(left: &[Range], right: &[Range]) -> Vec<Range> {
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while let (Some(&(left_start, left_end)), Some(&(right_start, right_end))) =
        (left.get(i), right.get(j))
    {
        let start = left_start.max(right_start);
        let end = left_end.min(right_end);
        if start <= end {
            out.push((start, end));
        }
        if left_end < right_end {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn ranges_subset(subset: &[Range], superset: &[Range]) -> bool {
    let mut j = 0;
    for &(sub_start, sub_end) in subset {
        while superset.get(j).is_some_and(|&(_, sup_end)| sup_end < sub_start) {
            j += 1;
        }
        let Some(&(sup_start, sup_end)) = superset.get(j) else {
            return false;
        };
        if sup_start > sub_start || sup_end < sub_end {
            return false;
        }
    }
    true
}

fn diff_ranges(left: &[Range], right: &[Range]) -> Vec<Range> {
    let mut out = Vec::new();
    let mut j = 0;
    for &(start, end) in left {
        let mut cursor = start;
        let mut exhausted = false;
        while right.get(j).is_some_and(|&(_, r_end)| r_end < cursor) {
            j += 1;
        }
        while let Some(&(r_start, r_end)) = right.get(j) {
            if r_start > end {
                break;
            }
            if r_start > cursor {
                out.push((cursor, r_start - 1));
            }
            if r_end >= end {
                exhausted = true;
                break;
            }
            cursor = r_end + 1;
            j += 1;
        }
        if !exhausted && cursor <= end {
            out.push((cursor, end));
        }
    }
    out
}

fn complement(intervals: &[Range], max: u128) -> Vec<Range> {
    let mut out = Vec::new();
    let mut next = 0;
    for &(start, end) in intervals {
        if next < start {
            out.push((next, start - 1));
        }
        if end == max {
            return out;
        }
        next = end + 1;
    }
    out.push((next, max));
    out
}

fn format_sample(set: &IpSet, limit: usize) -> Box<[String]> {
    let mut items = Vec::new();
    for &(start, end) in &set.v4 {
        if items.len() >= limit {
            break;
        }
        let s = Ipv4Addr::from(u32::try_from(start).unwrap_or(0));
        let e = Ipv4Addr::from(u32::try_from(end).unwrap_or(u32::MAX));
        items.push(if start == end {
            s.to_string()
        } else {
            format!("{s}-{e}")
        });
    }
    for &(start, end) in &set.v6 {
        if items.len() >= limit {
            break;
        }
        let s = Ipv6Addr::from(start);
        let e = Ipv6Addr::from(end);
        items.push(if start == end {
            s.to_string()
        } else {
            format!("{s}-{e}")
        });
    }
    items.into_boxed_slice()
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
                0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
            ],
            block: [0; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(input.len());
            if let (Some(dst), Some((head, tail))) = (
                self.block.get_mut(self.block_len..self.block_len + take),
                input.split_at_checked(take),
            ) {
                dst.copy_from_slice(head);
                self.block_len += take;
                input = tail;
            }
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        let (chunks, remainder) = input.as_chunks::<64>();
        for chunk in chunks {
            self.compress(chunk);
        }
        if !remainder.is_empty()
            && let Some(dst) = self.block.get_mut(..remainder.len())
        {
            dst.copy_from_slice(remainder);
            self.block_len = remainder.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.block_len > 56 {
            if let Some(tail) = self.block.get_mut(self.block_len..) {
                tail.fill(0);
            }
            let block = self.block;
            self.compress(&block);
            self.block.fill(0);
        } else if let Some(pad) = self.block.get_mut(self.block_len..56) {
            pad.fill(0);
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *dst = word.to_be_bytes();
        }
        out
    }

    #[allow(
        clippy::many_single_char_names,
        reason = "FIPS 180-4 SHA-256 working variables a..h and schedule w follow standard notation"
    )]
    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
            0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
            0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
            0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
            0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
            0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
            0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
            0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
            0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
            0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
            0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
            0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
            0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
            0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
            0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
            0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
        ];
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (dst, bytes) in w.iter_mut().zip(words) {
            *dst = u32::from_be_bytes(*bytes);
        }
        for i in 16..64 {
            if let (Some(&w15), Some(&w2), Some(&w16), Some(&w7)) =
                (w.get(i - 15), w.get(i - 2), w.get(i - 16), w.get(i - 7))
                && let Some(dst) = w.get_mut(i)
            {
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                *dst = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in K.iter().zip(&w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(k).wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialized_complement_and_intersection_preserve_canonical_membership() {
        let addresses = |start: &str, end: &str| {
            Condition::TargetIp(Box::new([IpInterval::new(
                start.parse().unwrap(),
                end.parse().unwrap(),
            )
            .unwrap()]))
        };
        let condition = Condition::All(Box::new([
            Condition::Any(Box::new([
                addresses("192.0.2.1", "192.0.2.4"),
                addresses("192.0.2.5", "192.0.2.8"),
                addresses("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ])),
            Condition::Not(Box::new(addresses("::ffff:192.0.2.2", "::ffff:192.0.2.6"))),
        ]));
        let set = IpSet::from_condition(&condition).unwrap();
        for (address, matches) in [
            ("192.0.2.1", true),
            ("192.0.2.2", false),
            ("::ffff:192.0.2.6", false),
            ("::ffff:192.0.2.7", true),
            ("192.0.2.9", false),
            ("::", true),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("255.255.255.255", false),
        ] {
            assert_eq!(set.contains(address.parse().unwrap()), matches, "{address}");
        }
        assert!(IpSet::from_condition(&Condition::TargetIpIsPrivate(true)).is_none());
    }

    #[test]
    fn canonical_ipv4_mapped_exclusion_and_set_algebra_hold() {
        let full_v6 = IpSet::from_condition(&Condition::TargetIp(Box::new([
            IpInterval::new("::".parse().unwrap(), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()).unwrap(),
        ])))
        .unwrap();
        assert!(!full_v6.contains("127.0.0.1".parse().unwrap()));
        assert!(!full_v6.contains("::ffff:127.0.0.1".parse().unwrap()));
        assert!(full_v6.contains("::1".parse().unwrap()));
        assert!(IpSet::covers_address_family([&full_v6]));

        let a: IpSet = [IpInterval::new("10.0.0.0".parse().unwrap(), "10.0.0.255".parse().unwrap()).unwrap()]
            .into_iter()
            .collect();
        let b: IpSet = [
            IpInterval::new("10.0.0.0".parse().unwrap(), "10.0.0.255".parse().unwrap()).unwrap(),
            IpInterval::new("10.0.1.0".parse().unwrap(), "10.0.1.255".parse().unwrap()).unwrap(),
        ]
        .into_iter()
        .collect();
        let c: IpSet = [IpInterval::new("10.0.0.10".parse().unwrap(), "10.0.1.255".parse().unwrap()).unwrap()]
            .into_iter()
            .collect();

        assert!(a.is_subset_of(&b));
        assert!(b.contains_all(&a));
        assert!(!b.shrinks_from(&a));
        assert!(c.shrinks_from(&b));
        let delta = IpSet::diff_summary(&a, &c);
        assert_eq!(delta.removed_intervals, 1);
        assert_eq!(delta.added_intervals, 1);
        assert_ne!(a.canonical_hash(), b.canonical_hash());
        assert_eq!(full_v6.complement().complement(), full_v6);
    }
}
