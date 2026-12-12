// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Positive and negative cache lifetimes for validated resource records.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use weneed_config_adapter::NativeDnsRecord;

use super::MAX_CNAME_DEPTH;
use super::{LookupFailure, QueryFamily};

pub(super) fn answer_addresses(
    answers: &[NativeDnsRecord],
    query: &RecordQuestion,
    rcode: u16,
) -> Result<Vec<IpAddr>, LookupFailure> {
    let Some(family) = query.address_family() else {
        return Ok(Vec::new());
    };
    if rcode != 0 {
        return Ok(Vec::new());
    }
    let (owner, _) = terminal_name(answers, query).ok_or(LookupFailure::MalformedResponse)?;
    let mut addresses = Vec::new();
    for record in answers.iter().filter(|record| {
        record.kind == query.kind && record.class == 1 && record.owner.eq_ignore_ascii_case(owner)
    }) {
        let data = record.rdata.as_ref();
        let address = match family {
            QueryFamily::Ipv4 => <[u8; 4]>::try_from(data)
                .ok()
                .map(|ip| Ipv4Addr::from(ip).into()),
            QueryFamily::Ipv6 => <[u8; 16]>::try_from(data)
                .ok()
                .map(|ip| Ipv6Addr::from(ip).into()),
        }
        .ok_or(LookupFailure::MalformedResponse)?;
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}
use super::wire_records::{RecordQuestion, RecordResponse};

pub(super) fn scope_lifetime(response: &mut RecordResponse, query: &RecordQuestion) -> Option<u32> {
    if !matches!(response.rcode, 0 | 3) {
        return None;
    }
    let [answers, authority, _] = &mut response.sections;
    let (terminal, alias_ttl) = terminal_name(answers, query)?;
    let answered = answers.iter().any(|record| {
        record.class == query.class
            && record.owner.eq_ignore_ascii_case(terminal)
            && (record.kind == query.kind || query.kind == 255)
    });
    if response.rcode == 0 && answered {
        return response
            .sections
            .iter()
            .flatten()
            .map(|record| record.ttl)
            .min();
    }
    if response.rcode == 3 && answered {
        return None;
    }

    let mut minimum = None;
    for record in authority.iter_mut().filter(|record| {
        record.kind == 6 && record.class == query.class && is_suffix(terminal, &record.owner)
    }) {
        // The upstream wire validator verified both SOA names and all five words.
        let data = record.rdata.as_ref();
        let soa_minimum =
            u32::from_be_bytes(data.get(data.len().checked_sub(4)?..)?.try_into().ok()?);
        let ttl = record.ttl.min(soa_minimum).min(alias_ttl);
        record.ttl = ttl;
        minimum = Some(minimum.map_or(ttl, |minimum: u32| minimum.min(ttl)));
    }
    minimum
}

fn terminal_name<'a>(
    answers: &'a [NativeDnsRecord],
    query: &'a RecordQuestion,
) -> Option<(&'a [u8], u32)> {
    let mut current = query.name.as_ref();
    if matches!(query.kind, 5 | 255) {
        return Some((current, u32::MAX));
    }
    let mut seen = vec![current];
    let mut ttl = u32::MAX;
    for _ in 0..=MAX_CNAME_DEPTH {
        let mut aliases = answers.iter().filter(|record| {
            record.kind == 5
                && record.class == query.class
                && record.owner.eq_ignore_ascii_case(current)
        });
        let Some(alias) = aliases.next() else {
            return Some((current, ttl));
        };
        if answers.iter().any(|record| {
            record.kind == query.kind
                && record.class == query.class
                && record.owner.eq_ignore_ascii_case(current)
        }) {
            return None;
        }
        let target = alias.rdata.as_ref();
        ttl = ttl.min(alias.ttl);
        for duplicate in aliases {
            if !duplicate.rdata.eq_ignore_ascii_case(target) {
                return None;
            }
            ttl = ttl.min(duplicate.ttl);
        }
        if seen.iter().any(|owner| owner.eq_ignore_ascii_case(target))
            || seen.len() > MAX_CNAME_DEPTH
        {
            return None;
        }
        seen.push(target);
        current = target;
    }
    None
}

fn is_suffix(mut name: &[u8], suffix: &[u8]) -> bool {
    loop {
        if name.eq_ignore_ascii_case(suffix) {
            return true;
        }
        let Some(&label) = name.first().filter(|&&label| (1..=63).contains(&label)) else {
            return false;
        };
        let Some(tail) = name.get(usize::from(label) + 1..) else {
            return false;
        };
        name = tail;
    }
}
