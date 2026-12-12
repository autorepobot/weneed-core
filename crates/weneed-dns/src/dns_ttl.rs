// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNSSEC TTL limits for an explicitly rewritten response.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use weneed_config_adapter::NativeDnsRecord;

pub struct SignedTtlLimits {
    by_rrset: BTreeMap<(Vec<u8>, u16, u16), u32>,
    now: Option<u32>,
}

impl SignedTtlLimits {
    #[must_use]
    pub fn covers(&self, record: &NativeDnsRecord, owner: &[u8]) -> bool {
        !self.by_rrset.is_empty()
            && self
                .by_rrset
                .contains_key(&(owner.to_ascii_lowercase(), record.class, record.kind))
    }

    #[must_use]
    pub fn new(
        sections: [&[NativeDnsRecord]; 3],
        query_name: &[u8],
        expand_wildcards: bool,
    ) -> Self {
        // RFC 4034 DNSSEC serial timestamps intentionally wrap modulo 2^32 seconds.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|time| u32::try_from(time.as_secs() & u64::from(u32::MAX)).unwrap_or(0));
        let mut by_rrset = BTreeMap::new();
        for signature in sections
            .into_iter()
            .flatten()
            .filter(|record| record.kind == 46)
        {
            let Some((kind, limit)) = signature_limit(&signature.rdata, now) else {
                continue;
            };
            let owner = if expand_wildcards {
                signature.owner_for(query_name)
            } else {
                &signature.owner
            };
            let key = (owner.to_ascii_lowercase(), signature.class, kind);
            by_rrset
                .entry(key)
                .and_modify(|current: &mut u32| *current = (*current).min(limit))
                .or_insert(limit);
        }
        Self { by_rrset, now }
    }

    #[must_use]
    pub fn rewrite(&self, value: u32, record: &NativeDnsRecord, owner: &[u8]) -> u32 {
        if record.kind == 46 {
            return signature_limit(&record.rdata, self.now)
                .map_or(0, |(_, limit)| value.min(limit));
        }
        if self.by_rrset.is_empty() {
            return value;
        }
        self.by_rrset
            .get(&(owner.to_ascii_lowercase(), record.class, record.kind))
            .map_or(value, |limit| value.min(*limit))
    }
}

fn signature_limit(data: &[u8], now: Option<u32>) -> Option<(u16, u32)> {
    let covered = u16::from_be_bytes(data.get(..2)?.try_into().ok()?);
    let original = u32::from_be_bytes(data.get(4..8)?.try_into().ok()?);
    let expiry = u32::from_be_bytes(data.get(8..12)?.try_into().ok()?);
    // DNSSEC timestamps use 32-bit serial arithmetic across wraparound.
    let remaining = now
        .map(|now| expiry.wrapping_sub(now))
        .filter(|delta| i32::try_from(*delta).is_ok())
        .unwrap_or(0);
    Some((covered, original.min(remaining)))
}
