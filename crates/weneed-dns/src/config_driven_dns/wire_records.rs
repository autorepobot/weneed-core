// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wire DNS questions and resource records for native upstream exchanges.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use weneed_config_adapter::{NativeDnsPredefined, NativeDnsRecord};
use weneed_routing_core::IpPrefix;

use super::{DnsQuery, LookupFailure, MAX_DNS_RECORDS, QueryFamily, ResponseEdns};
use crate::dns_edns::{ClientSubnet, EdnsOption};

#[derive(Clone, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "public DNS query struct mirrors orthogonal RFC 1035/6891 header and EDNS flags"
)]
pub struct RecordQuestion {
    pub name: Box<[u8]>,
    pub kind: u16,
    pub class: u16,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub authentic_data_requested: bool,
    pub edns: bool,
    pub dnssec_ok: bool,
    pub client_subnet: Option<IpPrefix>,
    pub non_simple: bool,
    pub edns_options: Option<Arc<[EdnsOption]>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct RecordQueryFlags(u8);

impl RecordQueryFlags {
    pub(super) const RECURSION_DESIRED: u8 = 1 << 0;
    pub(super) const CHECKING_DISABLED: u8 = 1 << 1;
    pub(super) const AUTHENTIC_DATA_REQUESTED: u8 = 1 << 2;
    pub(super) const EDNS: u8 = 1 << 3;
    pub(super) const DNSSEC_OK: u8 = 1 << 4;

    pub(super) const fn empty() -> Self {
        Self(0)
    }

    pub(super) const fn with(self, mask: u8, active: bool) -> Self {
        if active {
            Self(self.0 | mask)
        } else {
            Self(self.0 & !mask)
        }
    }

    pub(super) const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct RecordCacheKey {
    pub(super) kind: u16,
    pub(super) class: u16,
    pub(super) flags: RecordQueryFlags,
    pub(super) client_subnet: Option<IpPrefix>,
}

impl RecordQuestion {
    pub(super) fn address(name: Box<[u8]>, family: QueryFamily, client_subnet: IpPrefix) -> Self {
        Self {
            name,
            kind: family.qtype(),
            class: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: false,
            edns: true,
            dnssec_ok: false,
            client_subnet: Some(client_subnet),
            non_simple: false,
            edns_options: None,
        }
    }

    pub(super) const fn address_family(&self) -> Option<QueryFamily> {
        match (self.class, self.kind) {
            (1, 1) => Some(QueryFamily::Ipv4),
            (1, 28) => Some(QueryFamily::Ipv6),
            _ => None,
        }
    }

    pub(super) const fn cache_key(&self) -> RecordCacheKey {
        RecordCacheKey {
            kind: self.kind,
            class: self.class,
            flags: RecordQueryFlags::empty()
                .with(RecordQueryFlags::RECURSION_DESIRED, self.recursion_desired)
                .with(RecordQueryFlags::CHECKING_DISABLED, self.checking_disabled)
                .with(
                    RecordQueryFlags::AUTHENTIC_DATA_REQUESTED,
                    self.authentic_data_requested,
                )
                .with(RecordQueryFlags::EDNS, self.edns)
                .with(RecordQueryFlags::DNSSEC_OK, self.dnssec_ok),
            client_subnet: self.client_subnet,
        }
    }

    pub(super) fn is_simple_edns_downgrade_eligible(&self) -> bool {
        self.edns
            && !self.dnssec_ok
            && self.client_subnet.is_none()
            && !self.non_simple
            && self.edns_options.as_deref().is_none_or(<[_]>::is_empty)
    }

    pub(super) fn without_opt(&self) -> Self {
        let mut next = self.clone();
        next.edns = false;
        next.dnssec_ok = false;
        next.client_subnet = None;
        next.edns_options = None;
        next
    }

    pub(super) fn opt_length_offset(&self) -> Option<usize> {
        self.edns.then_some(12 + self.name.len() + 4 + 9)
    }

    pub(super) fn query_body(&self, id: u16) -> Result<Vec<u8>, LookupFailure> {
        let [id_hi, id_lo] = id.to_be_bytes();
        let flags_hi = u8::from(self.recursion_desired);
        let flags_lo =
            u8::from(self.checking_disabled) << 4 | u8::from(self.authentic_data_requested) << 5;
        let arcount_lo = u8::from(self.edns);
        let mut wire = Vec::with_capacity(
            12 + self.name.len() + 4 + if self.edns { 11 } else { 0 },
        );
        wire.extend_from_slice(&[
            id_hi, id_lo, flags_hi, flags_lo, 0, 1, 0, 0, 0, 0, 0, arcount_lo,
        ]);
        wire.extend_from_slice(&self.name);
        wire.extend_from_slice(&self.kind.to_be_bytes());
        wire.extend_from_slice(&self.class.to_be_bytes());
        if self.edns {
            let subnet = self.client_subnet.map(|subnet| ClientSubnet { subnet, scope: 0 });
            let options = self.edns_options.as_deref().unwrap_or_default();
            let length = usize::from(subnet.map_or(0, ClientSubnet::wire_len))
                + options.iter().map(EdnsOption::wire_len).sum::<usize>();
            if wire.len() + 11 + length > usize::from(u16::MAX) {
                return Err(LookupFailure::ResponseCode(1));
            }
            let rdlen = u16::try_from(length).map_err(|_| LookupFailure::ResponseCode(1))?;
            let [rd_hi, rd_lo] = rdlen.to_be_bytes();
            wire.extend_from_slice(&[
                0,
                0,
                41,
                4,
                208,
                0,
                0,
                u8::from(self.dnssec_ok) << 7,
                0,
                rd_hi,
                rd_lo,
            ]);
            if let Some(subnet) = subnet {
                subnet.append(&mut wire);
            }
            for option in options {
                option.append(&mut wire);
            }
        }
        Ok(wire)
    }
}

#[derive(Clone, Debug)]
pub struct RecordResponse {
    pub rcode: u16,
    pub sections: [Vec<NativeDnsRecord>; 3],
    pub(super) addresses: Vec<IpAddr>,
    pub received_at: Instant,
    pub http_age: Duration,
    cache_ttl: Option<u32>,
    upstream_ad: bool,
    authenticated_channel: bool,
    sent_subnet: Option<IpPrefix>,
    response_scope: Option<u8>,
    pub edns_options: Vec<EdnsOption>,
    pub predefined: bool,
}

impl RecordResponse {
    pub(super) fn snapshot_wire(&self, question: &RecordQuestion, now: Instant) -> Option<Vec<u8>> {
        if self.predefined || !self.edns_options.is_empty() || !matches!(self.rcode, 0 | 3) {
            return None;
        }
        let ecs_option = self
            .sent_subnet
            .zip(self.response_scope)
            .map(|(subnet, scope)| ClientSubnet { subnet, scope });
        let an_count = u16::try_from(self.sections[0].len()).ok()?;
        let ns_count = u16::try_from(self.sections[1].len()).ok()?;
        let additional_base = u16::try_from(self.sections[2].len()).ok()?;
        let additional_count = if ecs_option.is_some() {
            additional_base.checked_add(1)?
        } else {
            additional_base
        };
        let flags_hi = 0x80 | u8::from(question.recursion_desired);
        let flags_lo = 0x80
            | (u8::from(self.has_authenticated_data()) << 5)
            | u8::try_from(self.rcode).ok()?;
        let [an_hi, an_lo] = an_count.to_be_bytes();
        let [ns_hi, ns_lo] = ns_count.to_be_bytes();
        let [add_hi, add_lo] = additional_count.to_be_bytes();
        let mut wire = Vec::new();
        wire.extend_from_slice(&[
            0, 0, flags_hi, flags_lo, 0, 1, an_hi, an_lo, ns_hi, ns_lo, add_hi, add_lo,
        ]);
        wire.extend_from_slice(&question.name);
        wire.extend_from_slice(&question.kind.to_be_bytes());
        wire.extend_from_slice(&question.class.to_be_bytes());
        for records in &self.sections {
            for record in records {
                wire.extend_from_slice(&record.owner);
                wire.extend_from_slice(&record.kind.to_be_bytes());
                wire.extend_from_slice(&record.class.to_be_bytes());
                wire.extend_from_slice(&self.ttl(record.ttl, now).to_be_bytes());
                wire.extend_from_slice(&u16::try_from(record.rdata.len()).ok()?.to_be_bytes());
                wire.extend_from_slice(&record.rdata);
            }
        }
        if let Some(option) = ecs_option {
            wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0]);
            wire.extend_from_slice(&option.wire_len().to_be_bytes());
            option.append(&mut wire);
        }
        u16::try_from(wire.len()).is_ok().then_some(wire)
    }

    pub(super) fn from_predefined(response: &NativeDnsPredefined) -> Self {
        Self {
            rcode: response.rcode,
            sections: [response.answer.to_vec(), response.authority.to_vec(), response.additional.to_vec()],
            addresses: Vec::new(),
            received_at: Instant::now(),
            http_age: Duration::ZERO,
            cache_ttl: None,
            upstream_ad: false,
            authenticated_channel: false,
            sent_subnet: None,
            response_scope: None,
            edns_options: Vec::new(),
            predefined: true,
        }
    }

    pub(super) fn from_hosts(
        addresses: Vec<IpAddr>,
        sections: [Vec<NativeDnsRecord>; 3],
        ttl_secs: u32,
    ) -> Self {
        Self {
            rcode: 0,
            sections,
            addresses,
            received_at: Instant::now(),
            http_age: Duration::ZERO,
            cache_ttl: Some(ttl_secs),
            upstream_ad: false,
            authenticated_channel: false,
            sent_subnet: None,
            response_scope: None,
            edns_options: Vec::new(),
            predefined: true,
        }
    }

    pub(super) fn prepend_cnames(&mut self, cnames: &[NativeDnsRecord]) {
        if cnames.is_empty() {
            return;
        }
        self.sections[0].splice(0..0, cnames.iter().cloned());
    }

    #[must_use]
    pub fn subnet_for_client(&self, original: Option<IpPrefix>) -> (Option<ClientSubnet>, bool) {
        let Some(subnet) = original else {
            return (None, false);
        };
        let Some(sent) = self.sent_subnet.filter(|sent| sent.contains_prefix(subnet)) else {
            return (None, true);
        };
        match self.response_scope {
            Some(scope) if scope <= sent.prefix_len() => (Some(ClientSubnet { subnet, scope }), false),
            Some(_) => (None, true),
            None => (None, false),
        }
    }

    pub(super) fn authenticated_by_transport(&mut self) {
        self.authenticated_channel = true;
    }

    pub fn clear_authenticated_data(&mut self) {
        self.upstream_ad = false;
        self.authenticated_channel = false;
    }

    #[must_use]
    pub fn has_authenticated_data(&self) -> bool {
        if !self.authenticated_channel || !self.upstream_ad || !matches!(self.rcode, 0 | 3) {
            return false;
        }
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return false;
        };
        // RFC 4034/1982 RRSIG serial number arithmetic intentionally compares Unix seconds modulo 2^32.
        let now = u32::try_from(now.as_secs() & u64::from(u32::MAX)).unwrap_or(0);
        self.sections
            .iter()
            .flatten()
            .filter(|rr| rr.kind == 46)
            .all(|signature| {
                let data = &signature.rdata;
                data.get(8..16)
                    .and_then(|times| <[u8; 8]>::try_from(times).ok())
                    .is_some_and(|[e0, e1, e2, e3, s0, s1, s2, s3]| {
                        let expiry = u32::from_be_bytes([e0, e1, e2, e3]);
                        let start = u32::from_be_bytes([s0, s1, s2, s3]);
                        i32::try_from(expiry.wrapping_sub(now)).is_ok()
                            && i32::try_from(now.wrapping_sub(start)).is_ok()
                    })
            })
    }

    pub(super) fn cache_expiry(&self, cap: Duration) -> Option<Instant> {
        let lifetime = Duration::from_secs(u64::from(self.cache_ttl?))
            .saturating_sub(self.http_age)
            .min(cap);
        if lifetime.is_zero() {
            return None;
        }
        self.received_at.checked_add(lifetime)
    }

    pub(super) fn set_http_age(&mut self, age: Duration) {
        self.http_age = age;
    }

    #[must_use]
    pub fn ttl(&self, ttl: u32, now: Instant) -> u32 {
        let elapsed = now
            .saturating_duration_since(self.received_at)
            .saturating_add(self.http_age);
        ttl.saturating_sub(u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX))
    }
}

pub(super) enum RecordExchange {
    Complete(RecordResponse),
    Truncated,
}

struct ParsedSections {
    sections: [Vec<NativeDnsRecord>; 3],
    response_scope: Option<u8>,
    edns_options: Vec<EdnsOption>,
}

fn parse_sections(
    message: &[u8],
    cursor: &mut usize,
    counts: [u16; 3],
    question: &RecordQuestion,
    edns: ResponseEdns,
    rcode: &mut u16,
) -> Result<ParsedSections, LookupFailure> {
    let mut seen_opt = false;
    let mut response_scope = None;
    let mut edns_options = Vec::new();
    let mut sections = [Vec::new(), Vec::new(), Vec::new()];
    for (section, (count, target_section)) in counts.into_iter().zip(&mut sections).enumerate() {
        for _ in 0..count {
            let owner_start = *cursor;
            let owner = name(message, cursor, message.len(), true)?;
            let owner_end = *cursor;
            let kind = take_word(message, cursor)?;
            let class = take_word(message, cursor)?;
            let ttl = take_u32(message, cursor)?;
            let length = usize::from(take_word(message, cursor)?);
            let end = cursor
                .checked_add(length)
                .ok_or(LookupFailure::MalformedResponse)?;
            let data = message
                .get(*cursor..end)
                .ok_or(LookupFailure::MalformedResponse)?;
            if kind == 41 {
                if edns == ResponseEdns::Absent
                    || seen_opt
                    || section != 2
                    || owner != [0]
                    || owner_end != owner_start + 1
                    || (ttl >> 16) & 0xff != 0
                {
                    return Err(LookupFailure::MalformedResponse);
                }
                let options = super::parse_response_options(
                    data,
                    edns,
                    question.edns_options.as_deref().unwrap_or_default(),
                )?;
                if let Some(option) = options.client_subnet {
                    if Some(option.subnet) != question.client_subnet {
                        return Err(LookupFailure::MalformedResponse);
                    }
                    response_scope = Some(option.scope);
                }
                edns_options = options.forwarded;
                seen_opt = true;
                *rcode |= ((ttl >> 24) as u16) << 4;
            } else {
                if matches!(kind, 0 | 249..=255) || (kind == 24 && data.starts_with(&[0, 0])) {
                    return Err(LookupFailure::MalformedResponse);
                }
                let rdata = uncompress_rdata(message, *cursor, end, kind)?;
                if rdata.len() > usize::from(u16::MAX) {
                    return Err(LookupFailure::MalformedResponse);
                }
                if matches!(kind, 64 | 65)
                    && weneed_config_adapter::DnsSvcbRecord::parse(&rdata).is_none()
                {
                    return Err(LookupFailure::MalformedResponse);
                }
                target_section.push(NativeDnsRecord {
                    owner: owner.into(),
                    kind,
                    class,
                    ttl: if ttl & 0x8000_0000 == 0 { ttl } else { 0 },
                    rdata: rdata.into(),
                });
            }
            *cursor = end;
        }
    }
    Ok(ParsedSections {
        sections,
        response_scope,
        edns_options,
    })
}

pub(super) fn parse(
    message: &[u8],
    query: &DnsQuery,
    question: &RecordQuestion,
    edns: ResponseEdns,
) -> Result<RecordExchange, LookupFailure> {
    let header = message.get(..12).ok_or(LookupFailure::MalformedResponse)?;
    let flags = word(header, 2)?;
    let counts = [word(header, 6)?, word(header, 8)?, word(header, 10)?];
    let count: usize = counts.into_iter().map(usize::from).sum();
    if word(header, 0)? != query.id
        || flags & 0xf840 != 0x8000
        || word(header, 4)? != 1
        || count > MAX_DNS_RECORDS
    {
        return Err(LookupFailure::MalformedResponse);
    }
    let mut cursor = 12;
    let received = name(message, &mut cursor, message.len(), false)?;
    if !received.eq_ignore_ascii_case(&question.name)
        || take_word(message, &mut cursor)? != question.kind
        || take_word(message, &mut cursor)? != question.class
    {
        return Err(LookupFailure::MalformedResponse);
    }
    let truncated = flags & 0x0200 != 0;
    if truncated {
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if edns != ResponseEdns::Doq {
            return Ok(RecordExchange::Truncated);
        }
        #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
        return Ok(RecordExchange::Truncated);
    }
    let mut rcode = flags & 15;
    let ParsedSections {
        sections,
        response_scope,
        edns_options,
    } = parse_sections(message, &mut cursor, counts, question, edns, &mut rcode)?;
    if cursor != message.len() {
        return Err(LookupFailure::MalformedResponse);
    }
    if truncated {
        return Ok(RecordExchange::Truncated);
    }
    let addresses = super::record_cache::answer_addresses(&sections[0], question, rcode)?;
    let mut response = RecordResponse {
        rcode,
        sections,
        addresses,
        received_at: Instant::now(),
        http_age: Duration::ZERO,
        cache_ttl: None,
        upstream_ad: flags & 0x0020 != 0,
        authenticated_channel: false,
        sent_subnet: question.client_subnet,
        response_scope,
        edns_options,
        predefined: false,
    };
    response.cache_ttl = super::record_cache::scope_lifetime(&mut response, question);
    Ok(RecordExchange::Complete(response))
}

fn word(bytes: &[u8], offset: usize) -> Result<u16, LookupFailure> {
    let end = offset
        .checked_add(2)
        .ok_or(LookupFailure::MalformedResponse)?;
    let raw: [u8; 2] = bytes
        .get(offset..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(LookupFailure::MalformedResponse)?;
    Ok(u16::from_be_bytes(raw))
}

fn take_word(bytes: &[u8], cursor: &mut usize) -> Result<u16, LookupFailure> {
    let value = word(bytes, *cursor)?;
    *cursor += 2;
    Ok(value)
}

fn take_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, LookupFailure> {
    let end = cursor
        .checked_add(4)
        .ok_or(LookupFailure::MalformedResponse)?;
    let raw: [u8; 4] = bytes
        .get(*cursor..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(LookupFailure::MalformedResponse)?;
    *cursor = end;
    Ok(u32::from_be_bytes(raw))
}

/// Returns the uncompressed wire name and consumes only its original encoding.
fn name(
    message: &[u8],
    cursor: &mut usize,
    original_limit: usize,
    compressed: bool,
) -> Result<Vec<u8>, LookupFailure> {
    let mut position = *cursor;
    let mut bound = original_limit;
    let mut jumped = false;
    let mut output = Vec::new();
    // Labels consume bytes, and each backward pointer reduces bound.
    while position < bound {
        let byte = *message
            .get(position)
            .ok_or(LookupFailure::MalformedResponse)?;
        match byte {
            0 => {
                if !jumped {
                    *cursor = position + 1;
                }
                output.push(0);
                return Ok(output);
            }
            1..=63 => {
                let end = position + 1 + usize::from(byte);
                if end > bound || output.len() + 1 + usize::from(byte) >= 255 {
                    return Err(LookupFailure::MalformedResponse);
                }
                output.extend_from_slice(
                    message
                        .get(position..end)
                        .ok_or(LookupFailure::MalformedResponse)?,
                );
                position = end;
            }
            192..=255 if compressed => {
                if position + 2 > bound {
                    return Err(LookupFailure::MalformedResponse);
                }
                let target = usize::from(word(message, position)? & 0x3fff);
                if target < 12 || target >= position {
                    return Err(LookupFailure::MalformedResponse);
                }
                if !jumped {
                    *cursor = position + 2;
                    jumped = true;
                }
                bound = position;
                position = target;
            }
            _ => return Err(LookupFailure::MalformedResponse),
        }
    }
    Err(LookupFailure::MalformedResponse)
}

fn uncompress_rdata(
    message: &[u8],
    start: usize,
    end: usize,
    kind: u16,
) -> Result<Vec<u8>, LookupFailure> {
    let mut before = match kind {
        2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 12 | 14 | 17 | 39 | 47 => 0,
        15 | 18 | 21 | 26 | 36 | 64 | 65 => 2,
        24 | 46 => 18,
        33 => 6,
        35 => {
            let mut offset = start + 4;
            for _ in 0..3 {
                let len = *message
                    .get(offset)
                    .filter(|_| offset < end)
                    .ok_or(LookupFailure::MalformedResponse)?;
                offset += 1 + usize::from(len);
            }
            offset - start
        }
        16 => {
            let data = message.get(start..end).ok_or(LookupFailure::MalformedResponse)?;
            if data.is_empty() {
                return Err(LookupFailure::MalformedResponse);
            }
            let mut pos = 0;
            while pos < data.len() {
                let octets = usize::from(*data.get(pos).ok_or(LookupFailure::MalformedResponse)?);
                pos += 1 + octets;
                if pos > data.len() {
                    return Err(LookupFailure::MalformedResponse);
                }
            }
            return Ok(data.to_vec());
        }
        1 if end - start != 4 => return Err(LookupFailure::MalformedResponse),
        28 if end - start != 16 => return Err(LookupFailure::MalformedResponse),
        _ => {
            return message
                .get(start..end)
                .map(<[u8]>::to_vec)
                .ok_or(LookupFailure::MalformedResponse);
        }
    };
    before += start;
    let mut cursor = before;
    let suffix = matches!(kind, 24 | 46 | 47 | 64 | 65);
    let names = if matches!(kind, 6 | 14 | 17 | 26) {
        2
    } else {
        1
    };
    let compression = matches!(kind, 2..=9 | 12 | 14 | 15 | 17 | 18 | 21 | 26 | 36);
    let mut wire = message
        .get(start..before)
        .filter(|_| before < end)
        .ok_or(LookupFailure::MalformedResponse)?
        .to_vec();
    for _ in 0..names {
        wire.extend(name(message, &mut cursor, end, compression)?);
    }
    if kind == 6 && cursor + 20 != end || !suffix && kind != 6 && cursor != end {
        return Err(LookupFailure::MalformedResponse);
    }
    if matches!(kind, 24 | 46) && cursor == end {
        return Err(LookupFailure::MalformedResponse);
    }
    wire.extend_from_slice(
        message
            .get(cursor..end)
            .ok_or(LookupFailure::MalformedResponse)?,
    );
    Ok(wire)
}

#[cfg(test)]
mod compressed_max_labels_wire_tests {
    use super::*;

    #[test]
    fn cname_pointer_to_max_labels_decodes() {
        let mut message: Vec<u8> = Vec::with_capacity(269);
        message.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        for _ in 0..127 {
            message.extend_from_slice(&[1, b'a']);
        }
        message.push(0);
        message.extend_from_slice(&[0xc0, 0x0c]);
        assert_eq!(
            uncompress_rdata(&message, 267, 269, 5),
            Ok(message[12..267].to_vec()),
            "max_labels_pointer_name_rejected"
        );
    }

    #[test]
    fn short_cname_pointer_cursor_and_self_pointer_control() {
        let mut message: Vec<u8> = Vec::with_capacity(33);
        message.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        message.extend_from_slice(b"\x07example\x03com\x00");
        message.extend_from_slice(b"\x03www\xc0\x0c");
        message.extend_from_slice(&[0xc0, 0x1f]);
        assert_eq!(
            uncompress_rdata(&message, 25, 31, 5),
            Ok(b"\x03www\x07example\x03com\x00".to_vec()),
            "short_cname_uncompress_control"
        );
        let mut cursor = 25;
        assert_eq!(
            name(&message, &mut cursor, message.len(), true),
            Ok(b"\x03www\x07example\x03com\x00".to_vec()),
            "short_cname_name_control"
        );
        assert_eq!(cursor, 31, "short_cname_consumed_cursor_control");
        let mut self_pos = 31;
        assert_eq!(
            name(&message, &mut self_pos, message.len(), true),
            Err(LookupFailure::MalformedResponse),
            "self_pointer_rejection_control"
        );
    }
}

#[cfg(test)]
mod txt_character_string_wire_tests {
    use super::*;

    #[test]
    fn txt_overrun_and_zero_rdlength_rejected() {
        let mut message: Vec<u8> = vec![0x55; 32];
        message.extend_from_slice(&[5, b'a', b'b', b'c']);
        assert_eq!(
            uncompress_rdata(&message, 32, 36, 16),
            Err(LookupFailure::MalformedResponse),
            "txt_character_string_framing_rejected"
        );
        assert_eq!(
            uncompress_rdata(&message, 36, 36, 16),
            Err(LookupFailure::MalformedResponse),
            "txt_character_string_framing_rejected"
        );
    }

    #[test]
    fn txt_valid_strings_and_max_character_string_accepted() {
        let mut message: Vec<u8> = vec![0x55; 32];
        message.extend_from_slice(&[2, b'h', b'i', 0, 3, b'd', b'o', b'g']);
        message.push(255);
        message.extend_from_slice(&[b'x'; 255]);
        assert_eq!(
            uncompress_rdata(&message, 32, 40, 16),
            Ok(message[32..40].to_vec()),
            "valid_txt_strings_control"
        );
        assert_eq!(
            uncompress_rdata(&message, 40, 296, 16),
            Ok(message[40..296].to_vec()),
            "max_length_txt_string_control"
        );
    }
}
