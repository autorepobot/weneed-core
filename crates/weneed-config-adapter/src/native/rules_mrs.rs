// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use ruzstd::decoding::StreamingDecoder;
use weneed_routing_core::{Condition, DomainTrie, DomainTrieKind, IpInterval};

use super::invalid;
use crate::ConfigError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::native) enum Behavior {
    Domain,
    Ip,
}

impl Behavior {
    pub(super) fn parse(value: &str, path: &str) -> Result<Self, ConfigError> {
        match value {
            "domain" => Ok(Self::Domain),
            "ipCidr" => Ok(Self::Ip),
            _ => Err(invalid(path, "expected MRS behavior domain or ipCidr")),
        }
    }
}

pub(super) fn load(
    bytes: &[u8],
    expected: Option<Behavior>,
    maximum: u64,
    path: &str,
) -> Result<(Condition, bool), ConfigError> {
    let expanded = expand(bytes, maximum, path)?;
    let body = expanded
        .strip_prefix(b"MRS\x01")
        .ok_or_else(|| invalid(path, "invalid MRS file header"))?;
    let mut input = Input(body);
    let actual = match input.byte() {
        Some(0) => Behavior::Domain,
        Some(1) => Behavior::Ip,
        _ => return Err(invalid(path, "unsupported MRS behavior in file header")),
    };
    if expected.is_some_and(|expected| expected != actual) {
        return Err(invalid(
            path,
            "MRS file behavior does not match settings.behavior",
        ));
    }
    let count = input
        .count()
        .ok_or_else(|| invalid(path, "invalid MRS rule count"))?;
    let extra = input
        .count()
        .ok_or_else(|| invalid(path, "invalid MRS reserved field length"))?;
    input
        .take(extra)
        .ok_or_else(|| invalid(path, "truncated MRS reserved field"))?;
    if count == 0 {
        if input.0.is_empty() {
            return Ok((Condition::Any(Box::new([])), true));
        }
        return match actual {
            Behavior::Ip => {
                if input.byte() == Some(1) && input.count() == Some(0) && input.0.is_empty() {
                    Ok((Condition::Any(Box::new([])), true))
                } else {
                    Err(invalid(path, "invalid MRS IP range payload"))
                }
            }
            Behavior::Domain => {
                let trie = domain_trie(input)
                    .ok_or_else(|| invalid(path, "invalid MRS domain trie payload"))?;
                Ok((Condition::DomainTrie(Arc::new(trie)), true))
            }
        };
    }
    match actual {
        Behavior::Ip => ip_intervals(input)
            .map(|intervals| (Condition::TargetIp(intervals), false))
            .ok_or_else(|| invalid(path, "invalid MRS IP range payload")),
        Behavior::Domain => domain_trie(input)
            .map(|trie| (Condition::DomainTrie(Arc::new(trie)), false))
            .ok_or_else(|| invalid(path, "invalid MRS domain trie payload")),
    }
}

fn expand(mut bytes: &[u8], maximum: u64, path: &str) -> Result<Vec<u8>, ConfigError> {
    let malformed = || invalid(path, "invalid Zstandard stream in MRS file");
    let mut expanded = Vec::new();
    while !bytes.is_empty() {
        if let Some((magic, after_magic)) = bytes.split_first_chunk::<4>()
            && u32::from_le_bytes(*magic) & 0xffff_fff0 == 0x184d_2a50
        {
            let (length, stream) = after_magic.split_first_chunk::<4>().ok_or_else(malformed)?;
            let size = usize::try_from(u32::from_le_bytes(*length)).map_err(|_| malformed())?;
            bytes = stream.get(size..).ok_or_else(malformed)?;
            continue;
        }
        let mut frame = StreamingDecoder::new(bytes).map_err(|_| malformed())?;
        let remaining = maximum.saturating_sub(expanded.len() as u64);
        (&mut frame)
            .take(remaining.saturating_add(1))
            .read_to_end(&mut expanded)
            .map_err(|_| malformed())?;
        if expanded.len() as u64 > maximum {
            return Err(invalid(path, "MRS expanded contents exceed maxSizeBytes"));
        }
        let (rest, decoder) = frame.into_parts();
        if !decoder.is_finished()
            || rest.len() >= bytes.len()
            || decoder
                .get_checksum_from_data()
                .is_some_and(|checksum| decoder.get_calculated_checksum() != Some(checksum))
        {
            return Err(malformed());
        }
        bytes = rest;
    }
    Ok(expanded)
}

fn ip_intervals(mut input: Input<'_>) -> Option<Box<[IpInterval]>> {
    if input.byte()? != 1 {
        return None;
    }
    let count = input.count()?;
    if count == 0 || count.checked_mul(32)? != input.0.len() {
        return None;
    }
    let mut intervals = Vec::with_capacity(count);
    for _ in 0..count {
        intervals.push(IpInterval::new(input.ip()?, input.ip()?)?);
    }
    Some(intervals.into_boxed_slice())
}

fn domain_trie(mut input: Input<'_>) -> Option<DomainTrie> {
    if input.byte()? != 1 {
        return None;
    }
    let leaves = input.bitmap()?;
    let shape = input.bitmap()?;
    let count = input.count()?;
    let labels = input.take(count)?;
    if !input.0.is_empty() {
        return None;
    }
    DomainTrie::new(DomainTrieKind::Mihomo, leaves, shape, labels.into())
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn bitmap(&mut self) -> Option<Box<[u64]>> {
        let bytes = self.count()?.checked_mul(8)?;
        let (words, remainder) = self.take(bytes)?.as_chunks::<8>();
        if !remainder.is_empty() {
            return None;
        }
        Some(words.iter().copied().map(u64::from_be_bytes).collect())
    }

    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(value)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn count(&mut self) -> Option<usize> {
        usize::try_from(i64::from_be_bytes(self.take(8)?.try_into().ok()?)).ok()
    }

    fn ip(&mut self) -> Option<IpAddr> {
        let bytes = <[u8; 16]>::try_from(self.take(16)?).ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical())
    }
}
