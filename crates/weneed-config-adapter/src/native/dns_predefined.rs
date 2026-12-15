// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use base64ct::{Base64, Base64Unpadded, Encoding};
use serde_json::Value;
pub use weneed_routing_core::DnsResourceRecord as NativeDnsRecord;

use crate::ConfigError;
use crate::json::JsonObject;

use super::rules::string;
use super::{integer, invalid, take_array};

/// A local DNS response with fixed resource records and a full 12-bit RCODE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDnsPredefined {
    pub rcode: u16,
    pub answer: Box<[NativeDnsRecord]>,
    pub authority: Box<[NativeDnsRecord]>,
    pub additional: Box<[NativeDnsRecord]>,
}

pub(super) fn parse(action: &mut JsonObject) -> Result<NativeDnsPredefined, ConfigError> {
    let rcode = action.take_exact("rcode").map_or(Ok(0), |value| rcode(value, &action.field_path("rcode")))?;
    let answer = section(action, "answer")?;
    let authority = section(action, "ns")?;
    let additional = section(action, "extra")?;
    let size: usize = answer
        .iter()
        .chain(&authority)
        .chain(&additional)
        .map(|record| record.owner.len() + 10 + record.rdata.len())
        .sum();
    if size > usize::from(u16::MAX) - 12 {
        return Err(invalid(
            action.path(),
            "predefined DNS records exceed the wire message limit",
        ));
    }
    Ok(NativeDnsPredefined {
        rcode,
        answer,
        authority,
        additional,
    })
}

pub(super) fn rcode(value: Value, path: &str) -> Result<u16, ConfigError> {
    match value {
        Value::String(name) => rcode_name(&name).ok_or_else(|| invalid(path, "unknown DNS RCODE")),
        value => u16::try_from(integer(path, &value)?)
            .ok()
            .filter(|code| *code <= 4095)
            .ok_or_else(|| invalid(path, "DNS RCODE must be in 0..=4095")),
    }
}

fn rcode_name(name: &str) -> Option<u16> {
    Some(match name.to_ascii_uppercase().as_str() {
        "NOERROR" => 0,
        "FORMERR" => 1,
        "SERVFAIL" => 2,
        "NXDOMAIN" => 3,
        "NOTIMP" => 4,
        "REFUSED" => 5,
        "YXDOMAIN" => 6,
        "YXRRSET" => 7,
        "NXRRSET" => 8,
        "NOTAUTH" => 9,
        "NOTZONE" => 10,
        "DSOTYPENI" => 11,
        "BADVERS" | "BADSIG" => 16,
        "BADKEY" => 17,
        "BADTIME" => 18,
        "BADMODE" => 19,
        "BADNAME" => 20,
        "BADALG" => 21,
        "BADTRUNC" => 22,
        "BADCOOKIE" => 23,
        _ => return None,
    })
}

fn section(action: &mut JsonObject, field: &str) -> Result<Box<[NativeDnsRecord]>, ConfigError> {
    let path = action.field_path(field);
    take_array(action, field)?
        .into_iter()
        .enumerate()
        .map(|(index, value)| parse_record(value, &format!("{path}[{index}]")))
        .collect()
}

pub(super) fn parse_record(value: Value, path: &str) -> Result<NativeDnsRecord, ConfigError> {
    let text = string(value, path)?;
    let words = zone_words(&text).ok_or_else(|| invalid(path, "invalid DNS zone record"))?;
    let record = if let [single] = words.as_slice() {
        base64(single).and_then(|wire| parse_binary(&wire))
    } else {
        parse_zone(&words)
    }
    .ok_or_else(|| invalid(path, "invalid or unsupported DNS resource record"))?;
    if matches!(record.kind, 41 | 249 | 250)
        || (record.kind == 24 && record.rdata.starts_with(&[0, 0]))
    {
        return Err(invalid(path, "OPT and TSIG, TKEY or SIG(0) transaction records are prohibited"));
    }
    if !valid_rdata(record.kind, &record.rdata) {
        return Err(invalid(path, "invalid uncompressed DNS record data"));
    }
    Ok(record)
}

fn base64(text: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(text)
        .or_else(|_| Base64Unpadded::decode_vec(text))
        .ok()
}

fn parse_binary(wire: &[u8]) -> Option<NativeDnsRecord> {
    let owner_end = raw_name_end(wire, 0)?;
    let (owner, rest) = wire.split_at_checked(owner_end)?;
    let (&[k0, k1, c0, c1, t0, t1, t2, t3, l0, l1], data) = rest.split_first_chunk::<10>()?;
    let kind = u16::from_be_bytes([k0, k1]);
    let class = u16::from_be_bytes([c0, c1]);
    let ttl = u32::from_be_bytes([t0, t1, t2, t3]);
    let length = usize::from(u16::from_be_bytes([l0, l1]));
    if data.len() != length || !valid_rr_header(kind, class) {
        return None;
    }
    Some(NativeDnsRecord {
        owner: owner.into(),
        kind,
        class,
        ttl,
        rdata: data.into(),
    })
}

fn parse_zone(tokens: &[String]) -> Option<NativeDnsRecord> {
    let (owner, mut tokens) = tokens.split_first()?;
    let owner = zone_name(owner)?;
    let mut ttl = None;
    let mut class = None;
    loop {
        let (token, rest) = tokens.split_first()?;
        if ttl.is_none()
            && let Ok(seconds) = token.parse::<u32>()
        {
            ttl = Some(seconds);
        } else if class.is_none()
            && let Some(record_class) = zone_class(token)
        {
            class = Some(record_class);
        } else {
            break;
        }
        tokens = rest;
    }
    let (encoded_type, fields) = tokens.split_first()?;
    let kind = zone_type(encoded_type)?;
    let class = class.unwrap_or(1);
    if !valid_rr_header(kind, class) {
        return None;
    }
    let rdata = resource_data(kind, fields)?;
    u16::try_from(rdata.len()).ok()?;
    Some(NativeDnsRecord {
        owner: owner.into(),
        kind,
        class,
        ttl: ttl.unwrap_or(3600),
        rdata: rdata.into(),
    })
}

fn zone_type(text: &str) -> Option<u16> {
    let upper = text.to_ascii_uppercase();
    upper
        .strip_prefix("TYPE")
        .and_then(|code| code.parse().ok())
        .or_else(|| super::dns_query_type::parse(Value::String(upper), "$.dns").ok())
}

fn zone_class(text: &str) -> Option<u16> {
    let text = text.to_ascii_uppercase();
    match text.as_str() {
        "IN" => Some(1),
        "CH" => Some(3),
        "HS" => Some(4),
        class => class.strip_prefix("CLASS")?.parse::<u16>().ok(),
    }
}

fn valid_rr_header(kind: u16, class: u16) -> bool {
    !matches!(kind, 0 | 251..=255) && !matches!(class, 0 | 254 | 255)
}

fn resource_data(kind: u16, fields: &[String]) -> Option<Vec<u8>> {
    let first = fields.first()?;
    if first == "\\#" {
        let length = fields.get(1)?.parse::<usize>().ok()?;
        let data = hex(&fields.get(2..)?.concat())?;
        return (data.len() == length).then_some(data);
    }
    match (kind, fields) {
        (1, [address]) => Some(address.parse::<Ipv4Addr>().ok()?.octets().to_vec()),
        (28, [address]) => Some(address.parse::<Ipv6Addr>().ok()?.octets().to_vec()),
        (2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 39, [target]) => zone_name(target),
        (15 | 18 | 21 | 36, [value, target]) => {
            let mut bytes = word(value)?.to_vec();
            bytes.extend(zone_name(target)?);
            Some(bytes)
        }
        (33, [priority, weight, port, target]) => {
            let mut bytes = Vec::new();
            for value in [priority, weight, port] {
                bytes.extend(word(value)?);
            }
            bytes.extend(zone_name(target)?);
            Some(bytes)
        }
        (6, [mname, rname, serial, refresh, retry, expire, minimum]) => {
            let mut bytes = zone_name(mname)?;
            bytes.extend(zone_name(rname)?);
            for value in [serial, refresh, retry, expire, minimum] {
                bytes.extend(value.parse::<u32>().ok()?.to_be_bytes());
            }
            Some(bytes)
        }
        (13 | 16 | 99, strings) => {
            if (kind == 13 && strings.len() != 2) || strings.is_empty() {
                return None;
            }
            let mut bytes = Vec::new();
            for text in strings {
                let data = decode_text(text)?;
                bytes.push(u8::try_from(data.len()).ok()?);
                bytes.extend(data);
            }
            Some(bytes)
        }
        (257, [flags, tag, value]) => {
            if !tag.bytes().all(|byte| byte.is_ascii_alphanumeric()) || tag.is_empty() {
                return None;
            }
            let mut bytes = vec![flags.parse().ok()?, u8::try_from(tag.len()).ok()?];
            bytes.extend_from_slice(tag.as_bytes());
            bytes.extend(decode_text(value)?);
            Some(bytes)
        }
        (52 | 53, [usage, selector, matching, material @ ..]) => {
            let mut bytes = vec![
                usage.parse().ok()?,
                selector.parse().ok()?,
                matching.parse().ok()?,
            ];
            bytes.extend(hex(&material.concat())?);
            Some(bytes)
        }
        (43 | 59, [key, algorithm, digest_type, digest @ ..]) => {
            let mut bytes = word(key)?.to_vec();
            bytes.extend([algorithm.parse::<u8>().ok()?, digest_type.parse::<u8>().ok()?]);
            bytes.extend(hex(&digest.concat())?);
            Some(bytes)
        }
        (48 | 60, [flags, protocol, algorithm, key @ ..]) => {
            let mut bytes = word(flags)?.to_vec();
            bytes.extend([protocol.parse::<u8>().ok()?, algorithm.parse::<u8>().ok()?]);
            bytes.extend(base64(&key.concat())?);
            Some(bytes)
        }
        (64 | 65, [priority, target, params @ ..]) => service_binding(priority, target, params),
        _ => None,
    }
}

fn service_binding(priority: &str, target: &str, params: &[String]) -> Option<Vec<u8>> {
    let priority = priority.parse::<u16>().ok()?;
    let target = zone_name(target)?;
    if priority == 0 && !params.is_empty() {
        return None;
    }
    let mut values = BTreeMap::new();
    for param in params {
        let (key_text, value) = param
            .split_once('=')
            .map_or((param.as_str(), None), |(key, value)| (key, Some(value)));
        let (key, encoding) = param_key(key_text)?;
        let data = match (key, value) {
            // RFC 9460 §2.1: numeric keys already carry the wire value.
            (_, value) if matches!(encoding, SvcParamEncoding::Wire) => decode_text(value.unwrap_or(""))?,
            (0, Some(value)) => {
                let mut keys = value
                    .split(',')
                    .map(|text| param_key(text).map(|(code, _)| code))
                    .collect::<Option<Vec<_>>>()?;
                keys.sort_unstable();
                if keys.contains(&0)
                    || keys.iter().zip(keys.iter().skip(1)).any(|(a, b)| a == b)
                {
                    return None;
                }
                keys.into_iter().flat_map(u16::to_be_bytes).collect()
            }
            (1, Some(value)) => {
                let value = decode_text(value)?;
                // RFC 9460 §7.1.1 permits rejecting list escapes in named ALPN;
                // use the opaque key1 form to encode commas or backslashes.
                if value.contains(&b'\\') {
                    return None;
                }
                let mut data = Vec::new();
                for alpn in value.split(|&byte| byte == b',') {
                    if alpn.is_empty() {
                        return None;
                    }
                    data.push(u8::try_from(alpn.len()).ok()?);
                    data.extend_from_slice(alpn);
                }
                data
            }
            (2, None | Some("")) => Vec::new(),
            (3, Some(value)) => word(value)?.to_vec(),
            (4, Some(value)) => value
                .split(',')
                .map(|value| value.parse::<Ipv4Addr>().ok())
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .flat_map(|value| value.octets())
                .collect(),
            (6, Some(value)) => value
                .split(',')
                .map(|value| value.parse::<Ipv6Addr>().ok())
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .flat_map(|value| value.octets())
                .collect(),
            (5, Some(value)) => base64(value)?,
            (2, _) | (0 | 1 | 3 | 4 | 5 | 6, None) => return None,
            (_, Some(value)) => decode_text(value)?,
            (_, None) => Vec::new(),
        };
        if values.insert(key, data).is_some() {
            return None;
        }
    }
    if values.contains_key(&2) && !values.contains_key(&1) {
        return None;
    }
    if values.get(&0).is_some_and(|required| {
        required
            .as_chunks::<2>()
            .0
            .iter()
            .any(|&key| !values.contains_key(&u16::from_be_bytes(key)))
    }) {
        return None;
    }
    let mut bytes = priority.to_be_bytes().to_vec();
    bytes.extend(target);
    for (key, value) in values {
        bytes.extend(key.to_be_bytes());
        bytes.extend(u16::try_from(value.len()).ok()?.to_be_bytes());
        bytes.extend(value);
    }
    Some(bytes)
}

enum SvcParamEncoding {
    Named,
    Wire,
}

fn param_key(text: &str) -> Option<(u16, SvcParamEncoding)> {
    let code = match text {
        "mandatory" => 0,
        "alpn" => 1,
        "no-default-alpn" => 2,
        "port" => 3,
        "ipv4hint" => 4,
        "ech" => 5,
        "ipv6hint" => 6,
        "dohpath" => 7,
        "ohttp" => 8,
        _ => {
            let digits = text.strip_prefix("key")?;
            if (digits.len() > 1 && digits.starts_with('0'))
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let code = digits.parse::<u16>().ok()?;
            return (code != u16::MAX).then_some((code, SvcParamEncoding::Wire));
        }
    };
    Some((code, SvcParamEncoding::Named))
}

fn valid_rdata(kind: u16, data: &[u8]) -> bool {
    let name_is_all = |offset| raw_name_end(data, offset) == Some(data.len());
    match kind {
        1 => data.len() == 4,
        28 => data.len() == 16,
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 39 => name_is_all(0),
        15 | 18 | 21 | 36 => name_is_all(2),
        33 => name_is_all(6),
        6 => raw_name_end(data, 0)
            .and_then(|end| raw_name_end(data, end))
            .is_some_and(|end| end + 20 == data.len()),
        24 | 46 => raw_name_end(data, 18).is_some_and(|end| end < data.len()),
        64 | 65 => super::DnsSvcbRecord::parse_predefined(data).is_some(),
        13 | 16 | 99 => {
            let mut cursor = 0;
            let mut strings = 0;
            while let Some(length) = data.get(cursor) {
                strings += 1;
                cursor += 1 + usize::from(*length);
            }
            strings != 0 && cursor == data.len() && (kind != 13 || strings == 2)
        }
        _ => true,
    }
}

fn zone_words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut active = false;
    let mut grouped = false;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                word.push(character);
                word.push(chars.next()?);
                active = true;
            }
            '"' => {
                quoted = !quoted;
                active = true;
            }
            ';' if !quoted => {
                while chars.peek().is_some_and(|next| *next != '\n') {
                    chars.next();
                }
            }
            '(' | ')' if !quoted => {
                if grouped == (character == '(') {
                    return None;
                }
                grouped = !grouped;
                if active {
                    words.push(std::mem::take(&mut word));
                    active = false;
                }
            }
            value if value.is_whitespace() && !quoted => {
                if active {
                    words.push(std::mem::take(&mut word));
                    active = false;
                }
            }
            value => {
                word.push(value);
                active = true;
            }
        }
    }
    if quoted || grouped {
        return None;
    }
    if active {
        words.push(word);
    }
    Some(words)
}

fn zone_name(name: &str) -> Option<Vec<u8>> {
    if name == "." {
        return Some(vec![0]);
    }
    let mut encoded = Vec::new();
    let mut label = Vec::new();
    let mut bytes = name.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'.' => {
                push_label(&mut encoded, &label)?;
                label.clear();
            }
            b'\\' => label.push(escape(&mut bytes)?),
            byte if byte.is_ascii_graphic() => label.push(byte),
            _ => return None,
        }
    }
    if !label.is_empty() {
        push_label(&mut encoded, &label)?;
    }
    encoded.push(0);
    (encoded.len() <= 255 && encoded.len() > 1).then_some(encoded)
}

fn push_label(encoded: &mut Vec<u8>, label: &[u8]) -> Option<()> {
    if !(1..=63).contains(&label.len()) {
        return None;
    }
    encoded.push(u8::try_from(label.len()).ok()?);
    encoded.extend_from_slice(label);
    Some(())
}

fn raw_name_end(wire: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    loop {
        let label = usize::from(*wire.get(offset)?);
        if label > 63 || offset + label + 1 - start > 255 {
            return None;
        }
        offset += label + 1;
        if label == 0 {
            return Some(offset);
        }
    }
}

fn decode_text(text: &str) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'\\' {
            escape(&mut bytes)?
        } else {
            byte
        });
    }
    Some(decoded)
}

fn escape(bytes: &mut std::str::Bytes<'_>) -> Option<u8> {
    let first = bytes.next()?;
    if !first.is_ascii_digit() {
        return Some(first);
    }
    let digits = [first, bytes.next()?, bytes.next()?];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

fn word(text: &str) -> Option<[u8; 2]> {
    Some(text.parse::<u16>().ok()?.to_be_bytes())
}

fn hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Value, parse_record};

    #[test]
    fn numeric_svcparams_preserve_wire_bytes_and_validate_known_keys() {
        let parse = |params: &str| {
            parse_record(
                Value::String(format!("example.test. 60 IN HTTPS 1 . {params}")),
                "$",
            )
        };
        let numeric = parse(r"key3=\001\187 key667=hello").expect("numeric port");
        let named = parse("port=443 key667=hello").expect("named port");
        assert_eq!(numeric.rdata, named.rdata);
        assert_eq!(
            &*numeric.rdata,
            &[
                0, 1, 0, 0, 3, 0, 2, 1, 187, 2, 155, 0, 5, b'h', b'e', b'l', b'l', b'o'
            ],
        );
        assert!(parse(r"key0=\000\003 key3=\001\187").is_ok());
        assert!(parse(r"key1=\002h2 key2").is_ok());
        assert_eq!(
            parse("mandatory=key3 port=443").expect("numeric reference").rdata,
            parse("mandatory=port port=443").expect("named reference").rdata,
        );
        assert!(parse("key65534").is_ok());
        assert_eq!(
            parse(r"key4=\001\002\003\004 key6=\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\001")
                .expect("wire address hints").rdata,
            parse("ipv4hint=1.2.3.4 ipv6hint=::1").expect("named address hints").rdata,
        );
        for invalid in [
            r"key03=\001\187",
            r"key+3=\001\187",
            r"KEY3=\001\187",
            r"key00=\000\003 port=443",
            "key65535",
            "key65536",
            "key",
            "mandatory=key03 port=443",
            "mandatory=key+3 port=443",
            "mandatory=key3,port port=443",
            r"key4=\001\002\003",
            r"key6=\001\002\003\004",
            "key4",
            "key6",
            "key3=443",
            r"key3=\001",
            r"key3=\001\187 port=443",
            "key2",
            r"key0=\000\003",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn ech_svcparam_validates_the_same_wire_format_for_both_spellings() {
        use super::{Base64, Encoding};
        use std::fmt::Write as _;

        let parse = |param: &str| {
            parse_record(
                Value::String(format!("example.test. 60 IN HTTPS 1 . {param}")),
                "$",
            )
        };
        let named = |wire: &[u8]| format!("ech={}", Base64::encode_string(wire));
        let numeric = |wire: &[u8]| {
            let mut text = String::from("key5=");
            for byte in wire {
                write!(text, "\\{byte:03}").expect("write decimal escape");
            }
            text
        };

        let mut contents = vec![1, 0, 32, 0, 32, 9];
        contents.extend([0; 31]);
        contents.extend([0, 4, 0, 1, 0, 1, 0, 12]);
        contents.extend(b"example.test");
        contents.extend([0, 0]);
        let length = u16::try_from(contents.len()).expect("fixture fits ECHConfig");
        let mut list = (length + 4).to_be_bytes().to_vec();
        list.extend([0xfe, 0x0d]);
        list.extend(length.to_be_bytes());
        list.extend(contents);
        for valid in [list.as_slice(), &[0, 4, 0x12, 0x34, 0, 0]] {
            assert_eq!(
                parse(&named(valid)).expect("named ECH").rdata,
                parse(&numeric(valid)).expect("numeric ECH").rdata,
            );
        }
        for invalid in [
            &[][..],
            &[0, 0],
            &list[..list.len() - 1],
            &[0, 4, 0xfe, 0x0d, 0, 0],
            &[0, 4, 0x12, 0x34, 0, 1],
        ] {
            assert!(parse(&named(invalid)).is_err(), "{invalid:?}");
            assert!(parse(&numeric(invalid)).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn alpn_decodes_zone_escapes_before_splitting_and_rejects_list_escapes() {
        let parse = |param: &str| {
            parse_record(
                Value::String(format!("example.test. 60 IN HTTPS 16 . {param}")),
                "$",
            )
        };
        let plain = parse("alpn=h2,h3").expect("parse plain ALPN list");
        let escaped = parse(r"alpn=\1042\044h3").expect("decode ALPN identifiers and separator");
        assert_eq!(plain.rdata, escaped.rdata);
        assert_eq!(&plain.rdata[7..], b"\x02h2\x02h3");

        for invalid in [
            r#"alpn="f\\\\oo\\,bar,h2""#,
            r"alpn=f\\\092oo\092,bar,h2",
            "alpn=h2,,h3",
            "alpn=,h2",
            "alpn=h2,",
            r"alpn=\044h2",
            r"alpn=h2\044",
            r"alpn=h2\044\044h3",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }

        let raw = parse(r"key1=\008f\092oo\044bar\002h2")
            .expect("preserve literal backslash and comma in wire ALPN identifiers");
        assert_eq!(&raw.rdata[7..], b"\x08f\\oo,bar\x02h2");
    }

    #[test]
    fn alpn_length_limit_applies_to_each_decoded_identifier() {
        let parse = |id: &str| {
            parse_record(
                Value::String(format!("example.test. 60 IN SVCB 1 . alpn={id},h2")),
                "$",
            )
        };
        // The final escape occupies four presentation bytes but only one wire octet.
        let longest = format!(r"{}\255", "a".repeat(254));
        let record = parse(&longest).expect("accept a 255-octet identifier followed by h2");
        let mut expected = vec![255];
        expected.extend([b'a'; 254]);
        expected.extend_from_slice(b"\xff\x02h2");
        assert_eq!(&record.rdata[7..], expected.as_slice());
        assert!(parse(&format!("{longest}b")).is_err(), "reject a 256-octet ALPN identifier");
    }
}
