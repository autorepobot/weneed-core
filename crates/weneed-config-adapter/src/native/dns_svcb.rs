// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::borrow::Cow;
use std::ops::Range;

use super::NativeDnsIpStrategy;

/// Validated SVCB or HTTPS RDATA and the positions of its address hints.
pub struct DnsSvcbRecord<'a> {
    wire: &'a [u8],
    service_mode: bool,
    mandatory: &'a [u8],
    ipv4_hint: Option<Range<usize>>,
    ipv6_hint: Option<Range<usize>>,
}

impl<'a> DnsSvcbRecord<'a> {
    /// Parses uncompressed RDATA and validates the ordered `SvcParam` list.
    #[must_use]
    pub fn parse(wire: &'a [u8]) -> Option<Self> {
        Self::parse_inner(wire, false)
    }

    pub(super) fn parse_predefined(wire: &'a [u8]) -> Option<Self> {
        Self::parse_inner(wire, true)
    }

    fn parse_inner(wire: &'a [u8], validate_ech: bool) -> Option<Self> {
        let service_mode = word(wire, 0)? != 0;
        let mut offset = target_end(wire)?;
        let mut mandatory = &[][..];
        let mut ipv4_hint = None;
        let mut ipv6_hint = None;
        let mut keys = Vec::new();
        while offset < wire.len() {
            let key = word(wire, offset)?;
            let length = usize::from(word(wire, offset + 2)?);
            if key == u16::MAX || keys.last().is_some_and(|previous| *previous >= key) {
                return None;
            }
            let end = offset + 4 + length;
            let value = wire.get(offset + 4..end)?;
            match key {
                0 if length > 0 && length % 2 == 0 => mandatory = value,
                1 if valid_alpn(value) => {}
                2 if value.is_empty() => {}
                3 if length == 2 => {}
                4 if length > 0 && length % 4 == 0 => ipv4_hint = Some(offset..end),
                6 if length > 0 && length % 16 == 0 => ipv6_hint = Some(offset..end),
                5 if validate_ech && !valid_ech_config_list(value) => return None,
                8 if validate_ech && !value.is_empty() => return None,
                0..=4 | 6 => return None,
                _ => {}
            }
            keys.push(key);
            offset = end;
        }
        if keys.contains(&2) && !keys.contains(&1) {
            return None;
        }
        let mut previous = 0;
        for &pair in mandatory.as_chunks::<2>().0 {
            let key = u16::from_be_bytes(pair);
            if key <= previous || keys.binary_search(&key).is_err() {
                return None;
            }
            previous = key;
        }
        Some(Self {
            wire,
            service_mode,
            mandatory,
            ipv4_hint,
            ipv6_hint,
        })
    }

    /// Applies the output address family policy. A missing value means that a
    /// mandatory hint would have been removed, so the whole record is omitted.
    #[must_use]
    pub fn project(self, strategy: NativeDnsIpStrategy) -> Option<Cow<'a, [u8]>> {
        if !self.service_mode {
            return Some(Cow::Borrowed(self.wire));
        }
        let hint = match strategy {
            NativeDnsIpStrategy::Ipv4Only => self.ipv6_hint.map(|range| (6, range)),
            NativeDnsIpStrategy::Ipv6Only => self.ipv4_hint.map(|range| (4, range)),
            _ => None,
        };
        let Some((key, range)) = hint else {
            return Some(Cow::Borrowed(self.wire));
        };
        if self
            .mandatory
            .as_chunks::<2>()
            .0
            .iter()
            .any(|&pair| u16::from_be_bytes(pair) == key)
        {
            return None;
        }
        let prefix = self.wire.get(..range.start)?;
        let suffix = self.wire.get(range.end..)?;
        let mut projected = Vec::with_capacity(self.wire.len() - range.len());
        projected.extend_from_slice(prefix);
        projected.extend_from_slice(suffix);
        Some(Cow::Owned(projected))
    }
}

// RFC 9848 §3: the ech SvcParam carries a length-prefixed ECHConfigList.
fn valid_ech_config_list(mut wire: &[u8]) -> bool {
    let Some(mut configs) = ech_vector(&mut wire) else {
        return false;
    };
    if !wire.is_empty() || configs.is_empty() {
        return false;
    }
    while let Some((version, rest)) = configs.split_first_chunk::<2>() {
        configs = rest;
        let Some(contents) = ech_vector(&mut configs) else {
            return false;
        };
        // RFC 9849 §4: unknown versions remain opaque.
        if *version == [0xfe, 0x0d] && valid_ech_contents(contents).is_none() {
            return false;
        }
    }
    configs.is_empty()
}

fn valid_ech_contents(mut contents: &[u8]) -> Option<()> {
    contents = contents.get(3..)?; // config_id and kem_id
    if ech_vector(&mut contents)?.is_empty() {
        return None;
    }
    let suites = ech_vector(&mut contents)?;
    if suites.is_empty() || !suites.len().is_multiple_of(4) {
        return None;
    }
    let [_, name_len, rest @ ..] = contents else {
        return None;
    };
    if *name_len == 0 {
        return None;
    }
    contents = rest.get(usize::from(*name_len)..)?;
    let mut extensions = ech_vector(&mut contents)?;
    let mut seen = std::collections::BTreeSet::new();
    while let Some((kind, rest)) = extensions.split_first_chunk::<2>() {
        extensions = rest;
        ech_vector(&mut extensions)?;
        if !seen.insert(*kind) {
            return None;
        }
    }
    (contents.is_empty() && extensions.is_empty()).then_some(())
}

fn ech_vector<'a>(wire: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = wire.split_first_chunk::<2>()?;
    let (value, tail) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    *wire = tail;
    Some(value)
}

fn word(wire: &[u8], index: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        wire.get(index..index + 2)?.try_into().ok()?,
    ))
}

fn target_end(wire: &[u8]) -> Option<usize> {
    let mut position = 2;
    loop {
        let label = usize::from(*wire.get(position)?);
        position += 1;
        if label == 0 {
            return Some(position);
        }
        if label > 63 || position + label >= 257 {
            return None;
        }
        position += label;
    }
}

fn valid_alpn(mut wire: &[u8]) -> bool {
    if wire.is_empty() {
        return false;
    }
    while let Some((&length, next)) = wire.split_first() {
        if length == 0 {
            return false;
        }
        let Some(tail) = next.get(usize::from(length)..) else {
            return false;
        };
        wire = tail;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::DnsSvcbRecord;

    fn vector(bytes: &[u8]) -> Vec<u8> {
        let mut wire = u16::try_from(bytes.len()).expect("fixture vector length").to_be_bytes().to_vec();
        wire.extend_from_slice(bytes);
        wire
    }

    fn record(contents: &[u8]) -> Vec<u8> {
        // An unknown version followed by a known ECHConfig.
        let mut configs = vec![0x12, 0x34, 0, 0, 0xfe, 0x0d];
        configs.extend(vector(contents));
        let mut wire = vec![0, 1, 0, 0, 5];
        wire.extend(vector(&vector(&configs)));
        wire
    }

    #[test]
    fn only_predefined_records_require_structurally_valid_ech_contents() {
        let contents = |key: &[u8], suites: &[u8], name: &[u8], extensions: &[u8]| {
            let mut bytes = vec![1, 0, 32];
            bytes.extend(vector(key));
            bytes.extend(vector(suites));
            bytes.extend([0, u8::try_from(name.len()).expect("fixture name length")]);
            bytes.extend(name);
            bytes.extend(vector(extensions));
            bytes
        };
        let key = &[9; 32];
        let suites = &[0, 1, 0, 1];
        let name = b"example.test";
        let valid = contents(key, suites, name, &[0, 1, 0, 0]);
        assert!(DnsSvcbRecord::parse_predefined(&record(&valid)).is_some());
        let mut trailing = valid.clone();
        trailing.push(0);
        for malformed in [
            contents(&[], suites, name, &[]),
            contents(key, &[0, 1], name, &[]),
            contents(key, suites, &[], &[]),
            contents(key, suites, name, &[0, 1, 0, 0, 0, 1, 0, 0]),
            contents(key, suites, name, &[0, 1, 0, 1]),
            valid[..valid.len() - 1].to_vec(),
            trailing,
        ] {
            let wire = record(&malformed);
            assert!(DnsSvcbRecord::parse_predefined(&wire).is_none(), "{wire:?}");
            assert!(DnsSvcbRecord::parse(&wire).is_some(), "{wire:?}");
        }
    }
}

#[cfg(test)]
mod svcb_ohttp_empty_value_tests {
    use super::super::dns_predefined::parse_record;
    use super::DnsSvcbRecord;
    use serde_json::Value;

    fn record_wire(key_code: u16, value_bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 1, 0];
        out.extend_from_slice(&key_code.to_be_bytes());
        if let Ok(len_bytes) = u16::try_from(value_bytes.len()) {
            out.extend_from_slice(&len_bytes.to_be_bytes());
            out.extend_from_slice(value_bytes);
        }
        out
    }

    fn zone_https(params_text: &str) -> Value {
        let mut buf = String::from("example.test. 60 IN HTTPS 1 . ");
        buf.push_str(params_text);
        Value::String(buf)
    }

    #[test]
    fn nonempty_ohttp_rejected_in_predefined_paths() {
        for payload in [&b"1"[..], &b"true"[..]] {
            assert!(
                DnsSvcbRecord::parse_predefined(&record_wire(8, payload)).is_none(),
                "svcb_ohttp_predefined_empty_value_marker"
            );
        }
        for text in ["ohttp=1", "ohttp=true", "ohttp=x", r"key8=\001"] {
            assert!(
                parse_record(zone_https(text), "$").is_err(),
                "svcb_ohttp_predefined_empty_value_marker"
            );
        }
    }

    #[test]
    fn empty_ohttp_accepted_and_plain_parse_unchanged() {
        assert!(
            DnsSvcbRecord::parse_predefined(&record_wire(8, &[])).is_some(),
            "svcb_ohttp_predefined_empty_value_marker"
        );
        for text in ["ohttp", "ohttp=", "key8", "key8="] {
            assert!(
                parse_record(zone_https(text), "$").is_ok(),
                "svcb_ohttp_predefined_empty_value_marker"
            );
        }
        assert!(
            DnsSvcbRecord::parse(&record_wire(8, b"1")).is_some(),
            "svcb_ohttp_predefined_empty_value_marker"
        );
    }
}
