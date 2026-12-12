// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt;

/// The wildcard encoding used by a compact domain trie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainTrieKind {
    Mihomo,
    Singbox,
    AdGuard,
}

/// A validated domain trie kept in its compact level-order representation.
#[derive(Clone, Eq, PartialEq)]
pub struct DomainTrie {
    kind: DomainTrieKind,
    leaves: Box<[u64]>,
    shape: Box<[u64]>,
    labels: Box<[u8]>,
    ranks: Box<[usize]>,
}

impl fmt::Debug for DomainTrie {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DomainTrie")
            .field("kind", &self.kind)
            .field("nodes", &(self.labels.len() + 1))
            .finish_non_exhaustive()
    }
}

impl DomainTrie {
    /// Validates the tree and builds an index with one rank per bitmap word.
    #[must_use]
    pub fn new(
        kind: DomainTrieKind,
        leaves: Box<[u64]>,
        shape: Box<[u64]>,
        labels: Box<[u8]>,
    ) -> Option<Self> {
        validate(kind, &leaves, &shape, &labels)?;
        let mut ranks = Vec::with_capacity(shape.len() + 1);
        let mut ones = 0;
        ranks.push(ones);
        for word in &shape {
            ones += word.count_ones() as usize;
            ranks.push(ones);
        }
        Some(Self {
            kind,
            leaves,
            shape,
            labels,
            ranks: ranks.into_boxed_slice(),
        })
    }

    /// Matches a normalized hostname against exact names, suffixes, and label wildcards.
    #[must_use]
    pub fn contains(&self, canonical: &str) -> bool {
        let name = canonical.trim_end_matches('.');
        let reverse = name.chars().rev().collect::<String>();
        if self.matches_wire(reverse.as_bytes()) {
            return true;
        }
        if !name.split('.').any(|label| label.starts_with("xn--")) {
            return false;
        }
        let (unicode, valid) = idna::domain_to_unicode(name);
        valid.is_ok() && unicode != name && {
            let reversed = unicode.to_lowercase().chars().rev().collect::<String>();
            self.matches_wire(reversed.as_bytes())
        }
    }

    fn matches_wire(&self, reversed: &[u8]) -> bool {
        if self.kind == DomainTrieKind::AdGuard {
            return self.adguard_contains(reversed);
        }
        self.contains_reversed(0, reversed)
    }

    fn children(&self, node: usize) -> (usize, &[u8]) {
        let first = if node == 0 {
            0
        } else {
            self.node_end(node - 1) + 1
        };
        let start = first.saturating_sub(node);
        let end = self.node_end(node).saturating_sub(node);
        (start, self.labels.get(start..end).unwrap_or(&[]))
    }

    fn contains_reversed(&self, node: usize, suffix: &[u8]) -> bool {
        let (start, labels) = self.children(node);
        let child = |edge| {
            labels
                .binary_search(&edge)
                .ok()
                .map(|index| start + index + 1)
        };
        let first = suffix.first().copied();
        let is_suffix = match self.kind {
            DomainTrieKind::Mihomo => first.is_some() && child(b'+').is_some(),
            DomainTrieKind::Singbox => {
                child(b'\r').is_some()
                    || (first.is_none_or(|byte| byte == b'.') && child(b'\n').is_some())
            }
            DomainTrieKind::AdGuard => false,
        };
        if is_suffix {
            return true;
        }
        let Some((&byte, tail)) = suffix.split_first() else {
            return bit(&self.leaves, node);
        };
        if let Some(exact) = child(byte)
            && self.contains_reversed(exact, tail)
        {
            return true;
        }
        self.kind == DomainTrieKind::Mihomo
            && child(b'*').is_some_and(|wildcard| {
                let length = suffix
                    .iter()
                    .position(|&value| value == b'.')
                    .unwrap_or(suffix.len());
                length != 0
                    && suffix
                        .get(length..)
                        .is_some_and(|rest| self.contains_reversed(wildcard, rest))
            })
    }

    fn adguard_contains(&self, key: &[u8]) -> bool {
        let mut visited = HashMap::new();
        if self.adguard_walk(0, key, 0, 0, &mut visited) {
            return true;
        }
        if self.children(0).1.binary_search(&b'\x08').is_err() {
            return false;
        }
        let mut suffix = key;
        let mut tagged = Vec::with_capacity(key.len() + 1);
        loop {
            tagged.clear();
            tagged.push(b'\x08');
            tagged.extend_from_slice(suffix);
            visited.clear();
            if self.adguard_walk(0, &tagged, 0, 0, &mut visited) {
                return true;
            }
            let Some(separator) = suffix.iter().position(|&byte| byte == b'.') else {
                return false;
            };
            let Some(next) = suffix.get(separator + 1..) else {
                return false;
            };
            suffix = next;
        }
    }

    fn adguard_walk(
        &self,
        node: usize,
        key: &[u8],
        offset: usize,
        glob_depth: usize,
        visited: &mut HashMap<(usize, usize), usize>,
    ) -> bool {
        if glob_depth > 100 {
            return false;
        }
        let earlier = visited.entry((node, offset)).or_insert(usize::MAX);
        if *earlier <= glob_depth {
            return false;
        }
        *earlier = glob_depth;
        let (start, labels) = self.children(node);
        let child = |edge| {
            labels
                .binary_search(&edge)
                .ok()
                .map(|index| start + index + 1)
        };
        let whole_domain = child(b'\n').is_some();
        let prefix = child(b'\r').is_some();
        let Some(&next) = key.get(offset) else {
            return bit(&self.leaves, node)
                || prefix
                || whole_domain
                || child(b'\x08').is_some()
                || child(b'*').is_some_and(|child| {
                    self.adguard_walk(child, key, offset, glob_depth + 1, visited)
                });
        };
        if prefix || (whole_domain && next == b'.') {
            return true;
        }
        if let Some(exact) = child(next)
            && self.adguard_walk(exact, key, offset + 1, glob_depth, visited)
        {
            return true;
        }
        b"*\x08"
            .iter()
            .copied()
            .filter(|&glob| glob != next)
            .any(|glob| {
                child(glob).is_some_and(|child| {
                    (offset..=key.len())
                        .any(|end| self.adguard_walk(child, key, end, glob_depth + 1, visited))
                })
            })
    }

    fn node_end(&self, node: usize) -> usize {
        let word = self
            .ranks
            .partition_point(|&prefix| prefix <= node)
            .saturating_sub(1);
        let Some(&mut_word) = self.shape.get(word) else {
            return 0;
        };
        let mut remaining = mut_word;
        let rank = self.ranks.get(word).copied().unwrap_or(0);
        for _ in 0..node.saturating_sub(rank) {
            remaining &= remaining.wrapping_sub(1);
        }
        word * 64 + remaining.trailing_zeros() as usize
    }
}

fn validate(kind: DomainTrieKind, leaves: &[u64], shape: &[u64], labels: &[u8]) -> Option<()> {
    let nodes = labels.len().checked_add(1)?;
    let bits = nodes.checked_add(labels.len())?;
    if labels.is_empty()
        || !valid_extent(leaves, nodes)
        || !valid_extent(shape, bits)
        || bit(leaves, 0)
    {
        return None;
    }
    let mut offset = 0;
    let mut edges = 0;
    for node in 0..nodes {
        if node > edges || offset >= bits {
            return None;
        }
        let previous = node.checked_sub(1).and_then(|index| labels.get(index).copied());
        let first = edges;
        while offset < bits && !bit(shape, offset) {
            let label = *labels.get(edges)?;
            if (edges > first && labels.get(edges - 1).is_some_and(|&prev| prev >= label))
                || !valid_edge(kind, previous, label)
            {
                return None;
            }
            edges += 1;
            offset += 1;
        }
        let terminal = bit(leaves, node);
        let node_children = labels.get(first..edges)?;
        if offset >= bits
            || (first == edges && !terminal)
            || !valid_node(kind, previous, node_children, terminal)
            || (kind != DomainTrieKind::AdGuard && previous == Some(b'.') && terminal)
        {
            return None;
        }
        offset += 1;
    }
    (edges == labels.len() && offset == bits).then_some(())
}

fn valid_edge(kind: DomainTrieKind, previous: Option<u8>, label: u8) -> bool {
    match (kind, label) {
        (DomainTrieKind::Mihomo, b'+') | (DomainTrieKind::Singbox, b'\r') => previous == Some(b'.'),
        (DomainTrieKind::Mihomo, b'*') => previous.is_none_or(|value| value == b'.'),
        (DomainTrieKind::Singbox, b'\n') => previous.is_some_and(|value| value != b'.'),
        (DomainTrieKind::AdGuard, b'\r' | b'\n') => previous.is_some_and(|value| value != b'\x08'),
        (DomainTrieKind::AdGuard, b'\x08') => previous.is_none(),
        (DomainTrieKind::AdGuard, b'.') => true,
        (_, b'.') => previous.is_some_and(|value| value != b'.'),
        _ => !label.is_ascii_control() && !label.is_ascii_whitespace(),
    }
}

fn valid_node(kind: DomainTrieKind, previous: Option<u8>, children: &[u8], terminal: bool) -> bool {
    match (kind, previous) {
        (DomainTrieKind::Mihomo, Some(b'+')) | (DomainTrieKind::Singbox, Some(b'\r' | b'\n')) => {
            terminal && children.is_empty()
        }
        (DomainTrieKind::AdGuard, Some(b'\r' | b'\n')) => terminal && children.is_empty(),
        (DomainTrieKind::AdGuard, Some(b'\x08')) => !terminal && !children.is_empty(),
        (DomainTrieKind::Mihomo, Some(b'*')) => matches!(children, [] | [b'.']),
        _ => true,
    }
}

fn valid_extent(words: &[u64], bits: usize) -> bool {
    let trailing = bits % 64;
    words.len() == bits.div_ceil(64)
        && (trailing == 0 || words.last().is_some_and(|last| *last >> trailing == 0))
}

fn bit(words: &[u64], offset: usize) -> bool {
    words
        .get(offset / 64)
        .is_some_and(|word| word & (1 << (offset % 64)) != 0)
}
