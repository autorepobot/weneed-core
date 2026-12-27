#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use weneed_config_adapter::{CertKeyType, DomainPatternPlan};
use zeroize::Zeroizing;

use weneed_platform_net::log_runtime::push_json_str;
use crate::raw_tls_config;

// ASN.1 DER tags
const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_ENUMERATED: u8 = 0x0A;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

// Well-known OID DER content bytes (without tag/len)
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]; // 1.2.840.113549.1.1.11
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C]; // 1.2.840.113549.1.1.12
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D]; // 1.2.840.113549.1.1.13
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]; // 1.2.840.10045.4.3.3
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70]; // 1.3.101.112
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A]; // 1.3.14.3.2.26
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E]; // 2.5.29.14
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15
const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19
const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35
const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37
const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1
const OID_EXT_ACME_VALIDATION: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F]; // 1.3.6.1.5.5.7.1.31
const OID_EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E]; // 1.2.840.113549.1.9.14
const OID_AD_OCSP: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]; // 1.3.6.1.5.5.7.48.1
const OID_OCSP_BASIC: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]; // 1.3.6.1.5.5.7.48.1.1

pub fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if let Ok(short) = u8::try_from(len) {
        if short < 0x80 {
            out.push(short);
        } else {
            out.push(0x81);
            out.push(short);
        }
    } else if let Ok(len16) = u16::try_from(len) {
        out.push(0x82);
        out.extend_from_slice(&len16.to_be_bytes());
    } else if let Ok(len32) = u32::try_from(len) {
        let be = len32.to_be_bytes();
        if be[0] == 0 {
            out.push(0x83);
            out.extend_from_slice(&[be[1], be[2], be[3]]);
        } else {
            out.push(0x84);
            out.extend_from_slice(&be);
        }
    } else {
        let be = u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(0);
        let byte_count = 8 - first_nonzero;
        if let (Ok(tag_len), Some(tail)) = (u8::try_from(byte_count), be.get(first_nonzero..)) {
            out.push(0x80 | tag_len);
            out.extend_from_slice(tail);
        }
    }
}

#[must_use]
pub fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(tag);
    push_der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

#[must_use]
pub fn der_seq_parts(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(TAG_SEQUENCE, &body)
}

#[must_use]
pub fn der_seq_vecs(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(TAG_SEQUENCE, &body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(TAG_SET, body)
}

fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(TAG_OID, content)
}

fn der_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

fn der_bool(val: bool) -> Vec<u8> {
    vec![TAG_BOOLEAN, 0x01, if val { 0xFF } else { 0x00 }]
}

fn der_integer_u8(val: u8) -> Vec<u8> {
    der_integer_unsigned(&[val])
}

#[must_use]
pub fn der_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .and_then(|pos| bytes.get(pos..))
        .unwrap_or(&[0u8]);
    if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
        let mut body = Vec::with_capacity(1 + trimmed.len());
        body.push(0x00);
        body.extend_from_slice(trimmed);
        der_tlv(TAG_INTEGER, &body)
    } else {
        der_tlv(TAG_INTEGER, trimmed)
    }
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(TAG_BIT_STRING, &body)
}

pub struct DerReader<'a> {
    buf: &'a [u8],
}

impl<'a> DerReader<'a> {
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[must_use]
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// Reads the next DER TLV and returns `(tag, raw_tlv_with_header, body_slice)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the remaining DER slice is truncated, uses a non-canonical
    /// length encoding, or exceeds supported length bounds.
    pub fn read_tlv_with_raw(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let start = self.buf;
        let (&[tag, len_byte], rest_after_hdr) = start
            .split_first_chunk::<2>()
            .ok_or_else(|| "unexpected end of DER input".to_owned())?;
        let (header_len, len) = if len_byte < 0x80 {
            (2usize, usize::from(len_byte))
        } else {
            let num_bytes = usize::from(len_byte & 0x7F);
            if num_bytes == 0 || num_bytes > 4 {
                return Err("unsupported DER length encoding".to_owned());
            }
            let len_slice = rest_after_hdr
                .get(..num_bytes)
                .ok_or_else(|| "truncated DER length".to_owned())?;
            let mut len = 0usize;
            for &b in len_slice {
                len = (len << 8) | usize::from(b);
            }
            if len < 0x80 || len_slice.first().copied() == Some(0) {
                return Err("non-canonical DER length".to_owned());
            }
            (2 + num_bytes, len)
        };
        let end = header_len
            .checked_add(len)
            .ok_or_else(|| "DER length overflow".to_owned())?;
        let (raw, remaining) = start
            .split_at_checked(end)
            .ok_or_else(|| "truncated DER value".to_owned())?;
        let body = raw
            .get(header_len..)
            .ok_or_else(|| "truncated DER value".to_owned())?;
        self.buf = remaining;
        Ok((tag, raw, body))
    }

    /// Reads the next DER TLV and returns `(tag, body_slice)`.
    ///
    /// # Errors
    ///
    /// Returns an error if decoding the TLV header or length fails.
    pub fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), String> {
        let (tag, _, body) = self.read_tlv_with_raw()?;
        Ok((tag, body))
    }

    /// Reads the next DER TLV and verifies that its tag matches `expected`.
    ///
    /// # Errors
    ///
    /// Returns an error if decoding fails or the tag does not match `expected`.
    pub fn expect_tag(&mut self, expected: u8) -> Result<&'a [u8], String> {
        let (tag, body) = self.read_tlv()?;
        if tag != expected {
            return Err(format!("expected DER tag 0x{expected:02x}, got 0x{tag:02x}"));
        }
        Ok(body)
    }
}

fn civil_from_unix_secs(unix_secs: u64) -> (i32, u8, u8, u8, u8, u8) {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX / 2);
    let rem = u32::try_from(unix_secs % 86_400).unwrap_or(0);
    let hour = u8::try_from(rem / 3600).unwrap_or(0);
    let minute = u8::try_from((rem % 3600) / 60).unwrap_or(0);
    let second = u8::try_from(rem % 60).unwrap_or(0);
    // Howard Hinnant civil_from_days (days since 1970-01-01)
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u32::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = i32::try_from(y + i64::from(m <= 2)).unwrap_or(i32::MAX);
    (
        year,
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
        hour,
        minute,
        second,
    )
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = u32::try_from(y - era * 400).unwrap_or(0);
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + i64::from(doe) - 719_468
}

/// Parses an RFC 3339 UTC/offset timestamp string into UNIX epoch seconds.
///
/// # Errors
///
/// Returns an error if `raw` is not a valid post-epoch RFC 3339 timestamp.
pub fn parse_rfc3339_secs(raw: &str) -> Result<u64, String> {
    let bytes = raw.trim().as_bytes();
    let Some((prefix, mut rest)) = bytes.split_first_chunk::<19>() else {
        return Err(format!("invalid RFC 3339 timestamp '{raw}'"));
    };
    if prefix[4] != b'-'
        || prefix[7] != b'-'
        || (prefix[10] != b'T' && prefix[10] != b't')
        || prefix[13] != b':'
        || prefix[16] != b':'
    {
        return Err(format!("invalid RFC 3339 timestamp '{raw}'"));
    }
    let parse_u32 = |s: &[u8]| -> Result<u32, String> {
        if !s.iter().all(u8::is_ascii_digit) {
            return Err(format!("invalid timestamp number in '{raw}'"));
        }
        let txt = std::str::from_utf8(s).map_err(|_| format!("invalid timestamp '{raw}'"))?;
        txt.parse::<u32>()
            .map_err(|_| format!("invalid timestamp number in '{raw}'"))
    };
    let year = i64::from(parse_u32(&[prefix[0], prefix[1], prefix[2], prefix[3]])?);
    let month = parse_u32(&[prefix[5], prefix[6]])?;
    let day = parse_u32(&[prefix[8], prefix[9]])?;
    let hour = parse_u32(&[prefix[11], prefix[12]])?;
    let minute = parse_u32(&[prefix[14], prefix[15]])?;
    let second = parse_u32(&[prefix[17], prefix[18]])?;
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!("out-of-range RFC 3339 fields in '{raw}'"));
    }
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let digits = after_dot
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return Err(format!("empty fractional seconds in '{raw}'"));
        }
        rest = after_dot.get(digits..).unwrap_or(&[]);
    }
    let tz_offset_secs: i64 = match rest {
        [b'Z' | b'z'] => 0,
        [sign_byte @ (b'+' | b'-'), h0, h1, b':', m0, m1] => {
            let sign = if *sign_byte == b'+' { 1i64 } else { -1i64 };
            let off_h = i64::from(parse_u32(&[*h0, *h1])?);
            let off_m = i64::from(parse_u32(&[*m0, *m1])?);
            if off_h > 23 || off_m > 59 {
                return Err(format!("invalid timezone offset in '{raw}'"));
            }
            sign * (off_h * 3600 + off_m * 60)
        }
        [b'Z' | b'z', ..] => return Err(format!("trailing garbage in timestamp '{raw}'")),
        _ => return Err(format!("missing or invalid timezone suffix in '{raw}'")),
    };
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400
        + i64::from(hour) * 3600
        + i64::from(minute) * 60
        + i64::from(second)
        - tz_offset_secs;
    if second == 60 && !is_utc_month_boundary(year, secs) {
        return Err(format!("invalid leap second in '{raw}'"));
    }
    u64::try_from(secs).map_err(|_| format!("pre-epoch timestamp '{raw}'"))
}

// A second numbered 60 rolls into the first UTC second of a month.
// Validate its position independently of historical leap-second tables.
// Applying an offset can move the boundary into the adjacent year.
fn is_utc_month_boundary(local_year: i64, rolled_secs: i64) -> bool {
    let day = rolled_secs.div_euclid(86_400);
    rolled_secs.rem_euclid(86_400) == 0
        && (local_year - 1..=local_year + 1)
            .any(|year| (1..=12).any(|month| day == days_from_civil(year, month, 1)))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(year) { 29 } else { 28 },
        _ => 0,
    }
}

fn parse_http_month(mon: &str) -> Option<u32> {
    match mon {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_http_hms(raw: &str) -> Option<(u32, u32, u32)> {
    let &[h0, h1, b':', m0, m1, b':', s0, s1] = raw.as_bytes() else {
        return None;
    };
    let parse2 = |a: u8, b: u8| -> Option<u32> {
        let pair = [a, b];
        std::str::from_utf8(&pair).ok()?.parse::<u32>().ok()
    };
    let h = parse2(h0, h1)?;
    let m = parse2(m0, m1)?;
    let s = parse2(s0, s1)?;
    if h > 23 || m > 59 || s > 60 {
        return None;
    }
    Some((h, m, s))
}

fn is_short_weekday(day: &str) -> bool {
    matches!(day, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
}

fn is_long_weekday(day: &str) -> bool {
    matches!(
        day,
        "Monday" | "Tuesday" | "Wednesday" | "Thursday" | "Friday" | "Saturday" | "Sunday"
    )
}

/// Parses an RFC 9110 §5.6.7 HTTP-date (IMF-fixdate, obsolete RFC 850, or ANSI C `asctime()`)
/// into UNIX epoch seconds (UTC).
///
/// # Errors
///
/// Returns an error if `raw` does not match any supported post-epoch HTTP-date format.
pub fn parse_http_date_secs(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let err = || format!("invalid HTTP-date '{raw}'");

    let (year, month, day, hour, minute, second) =
        if let Some((dow, rest)) = trimmed.split_once(',') {
            let rest = rest.trim_start_matches(' ');
            let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
            match parts.as_slice() {
                [day_s, mon_s, year_s, hms_s, "GMT"] if is_short_weekday(dow) => {
                    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
                    if day_s.len() != 2 || year_s.len() != 4 {
                        return Err(err());
                    }
                    let day = day_s.parse::<u32>().map_err(|_| err())?;
                    let month = parse_http_month(mon_s).ok_or_else(err)?;
                    let year = year_s.parse::<i64>().map_err(|_| err())?;
                    let (hour, minute, second) = parse_http_hms(hms_s).ok_or_else(err)?;
                    (year, month, day, hour, minute, second)
                }
                [date_token, hms_s, "GMT"] if is_long_weekday(dow) => {
                    // RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
                    let dmy: Vec<&str> = date_token.split('-').collect();
                    let [day_s, mon_s, yy_s] = dmy.as_slice() else {
                        return Err(err());
                    };
                    if day_s.len() != 2 || yy_s.len() != 2 {
                        return Err(err());
                    }
                    let day = day_s.parse::<u32>().map_err(|_| err())?;
                    let month = parse_http_month(mon_s).ok_or_else(err)?;
                    let yy = yy_s.parse::<i64>().map_err(|_| err())?;
                    let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
                    let (hour, minute, second) = parse_http_hms(hms_s).ok_or_else(err)?;
                    (year, month, day, hour, minute, second)
                }
                _ => return Err(err()),
            }
        } else {
            // asctime(): "Sun Nov  6 08:49:37 1994"
            let parts: Vec<&str> = trimmed.split(' ').filter(|s| !s.is_empty()).collect();
            let [dow, mon_s, day_s, hms_s, year_s] = parts.as_slice() else {
                return Err(err());
            };
            if !is_short_weekday(dow) || year_s.len() != 4 {
                return Err(err());
            }
            let month = parse_http_month(mon_s).ok_or_else(err)?;
            let day = day_s.parse::<u32>().map_err(|_| err())?;
            let (hour, minute, second) = parse_http_hms(hms_s).ok_or_else(err)?;
            let year = year_s.parse::<i64>().map_err(|_| err())?;
            (year, month, day, hour, minute, second)
        };

    if year < 1970 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Err(err());
    }
    let days = days_from_civil(year, month, day);
    let start = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60;
    if second == 60 && !is_utc_month_boundary(year, start + 60) {
        return Err(err());
    }
    let secs = start + i64::from(second.min(59));
    u64::try_from(secs).map_err(|_| err())
}

/// Parses an RFC 9110 §10.2.3 `Retry-After` header value (`delay-seconds` or `HTTP-date`)
/// into a delay in seconds relative to `now_unix`.
#[must_use]
pub fn parse_retry_after_secs(raw: &str, now_unix: u64) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok();
    }
    parse_http_date_secs(trimmed)
        .ok()
        .map(|target| target.saturating_sub(now_unix))
}

fn parse_asn1_time_secs(tag: u8, body: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(body).map_err(|_| "non-UTF8 ASN.1 time".to_owned())?;
    let bytes = text.as_bytes();
    let parse_two = |s: &[u8]| -> Result<u32, String> {
        if s.len() != 2 || !s.iter().all(u8::is_ascii_digit) {
            return Err("bad ASN.1 digits".to_owned());
        }
        let v = std::str::from_utf8(s).map_err(|_| "bad ASN.1 time".to_owned())?;
        v.parse::<u32>().map_err(|_| "bad ASN.1 digits".to_owned())
    };
    let (year, rest): (i64, &[u8]) = match tag {
        TAG_UTC_TIME => {
            let without_z = bytes
                .strip_suffix(b"Z")
                .ok_or_else(|| "invalid UTCTime".to_owned())?;
            let (yy_bytes, tail) = without_z
                .split_at_checked(2)
                .ok_or_else(|| "invalid UTCTime".to_owned())?;
            let yy = parse_two(yy_bytes)?;
            let year = if yy >= 50 {
                1900 + i64::from(yy)
            } else {
                2000 + i64::from(yy)
            };
            (year, tail)
        }
        TAG_GENERALIZED_TIME => {
            let without_z = bytes
                .strip_suffix(b"Z")
                .ok_or_else(|| "invalid GeneralizedTime".to_owned())?;
            let (yyyy_bytes, tail) = without_z
                .split_at_checked(4)
                .ok_or_else(|| "invalid GeneralizedTime".to_owned())?;
            let yyyy = if yyyy_bytes.iter().all(u8::is_ascii_digit) {
                std::str::from_utf8(yyyy_bytes)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
            } else {
                None
            }
            .ok_or_else(|| "invalid GeneralizedTime year".to_owned())?;
            let no_frac = if let Some(dot) = tail.iter().position(|&b| b == b'.') {
                let frac = tail
                    .get(dot + 1..)
                    .ok_or_else(|| "invalid GeneralizedTime fraction".to_owned())?;
                if frac.is_empty() || !frac.iter().all(u8::is_ascii_digit) {
                    return Err("invalid GeneralizedTime fraction".to_owned());
                }
                tail.get(..dot)
                    .ok_or_else(|| "invalid GeneralizedTime".to_owned())?
            } else {
                tail
            };
            (yyyy, no_frac)
        }
        _ => return Err("unexpected ASN.1 time tag".to_owned()),
    };
    let &[m0, m1, d0, d1, h0, h1, mi0, mi1, s0, s1] = rest else {
        return Err("invalid ASN.1 time precision".to_owned());
    };
    let month = parse_two(&[m0, m1])?;
    let day = parse_two(&[d0, d1])?;
    let hour = parse_two(&[h0, h1])?;
    let minute = parse_two(&[mi0, mi1])?;
    let second = parse_two(&[s0, s1])?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err("out-of-range ASN.1 time".to_owned());
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    if second == 60 && !is_utc_month_boundary(year, secs) {
        return Err("invalid ASN.1 leap second".to_owned());
    }
    u64::try_from(secs).map_err(|_| "pre-epoch ASN.1 time".to_owned())
}

fn der_x509_time(unix_secs: u64) -> Vec<u8> {
    let (year, month, day, hour, minute, second) = civil_from_unix_secs(unix_secs);
    if (1950..=2049).contains(&year) {
        let yy = u8::try_from(year.rem_euclid(100)).unwrap_or(0);
        let s = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(TAG_UTC_TIME, s.as_bytes())
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
    }
}

#[must_use]
pub fn format_rfc3339_secs(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, second) = civil_from_unix_secs(unix_secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[must_use]
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    let mut out = String::with_capacity(label.len() * 2 + b64.len() + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

#[must_use]
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[must_use]
pub fn now_unix_secs_with_clock(clock: Option<&Arc<weneed_platform_net::NtpClock>>) -> u64 {
    clock.map_or_else(now_unix_secs, |c| c.now_unix_secs())
}

#[derive(Clone)]
pub enum ManagedKeyKind {
    EcdsaP256 {
        pkcs8_der: Zeroizing<Vec<u8>>,
        pub_uncompressed: [u8; 65],
    },
    EcdsaP384 {
        pkcs8_der: Zeroizing<Vec<u8>>,
        pub_uncompressed: [u8; 97],
    },
    Ed25519 {
        pkcs8_der: Zeroizing<Vec<u8>>,
        pub_raw: [u8; 32],
    },
    Rsa {
        pkcs8_der: Option<Zeroizing<Vec<u8>>>,
        pkcs1_der: Option<Zeroizing<Vec<u8>>>,
        rsa_public_der: Vec<u8>,
        spki_der: Vec<u8>,
        modulus_be: Vec<u8>,
        exponent_be: Vec<u8>,
    },
    Sec1Ecdsa {
        curve: CertKeyType,
        sec1_der: Zeroizing<Vec<u8>>,
        pub_uncompressed: Vec<u8>,
    },
}

#[derive(Clone)]
pub struct ManagedSigningKey {
    kind: ManagedKeyKind,
    key_type: CertKeyType,
    pem: Zeroizing<String>,
}

impl fmt::Debug for ManagedSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedSigningKey")
            .field("key_type", &self.key_type)
            .finish_non_exhaustive()
    }
}

impl ManagedSigningKey {
    /// Generates a new private key of the requested `key_type`.
    ///
    /// # Errors
    ///
    /// Returns an error if cryptographic key generation or PKCS#8 export fails.
    pub fn generate(key_type: CertKeyType) -> Result<Self, String> {
        let rng = SystemRandom::new();
        match key_type {
            CertKeyType::P256 => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                    .map_err(|_| "failed to generate P-256 keypair".to_owned())?;
                Self::from_pkcs8_der(doc.as_ref())
            }
            CertKeyType::P384 => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                    .map_err(|_| "failed to generate P-384 keypair".to_owned())?;
                Self::from_pkcs8_der(doc.as_ref())
            }
            CertKeyType::Ed25519 => {
                let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| "failed to generate Ed25519 keypair".to_owned())?;
                Self::from_pkcs8_der(doc.as_ref())
            }
            CertKeyType::Rsa2048 => Self::generate_rsa(KeySize::Rsa2048),
            CertKeyType::Rsa4096 => Self::generate_rsa(KeySize::Rsa4096),
        }
    }

    fn generate_rsa(size: KeySize) -> Result<Self, String> {
        let priv_key = PrivateDecryptingKey::generate(size)
            .map_err(|_| "failed to generate RSA keypair".to_owned())?;
        let pkcs8 = AsDer::<Pkcs8V1Der>::as_der(&priv_key)
            .map_err(|_| "failed to export RSA PKCS#8 DER".to_owned())?;
        Self::from_pkcs8_der(pkcs8.as_ref())
    }

    /// Parses a managed signing key from a PEM-encoded PKCS#8, PKCS#1, or SEC1 private key.
    ///
    /// # Errors
    ///
    /// Returns an error if PEM decoding fails or the key algorithm/format is unsupported.
    pub fn from_pem_str(pem_str: &str) -> Result<Self, String> {
        let key = PrivateKeyDer::from_pem_slice(pem_str.as_bytes())
            .map_err(|err| format!("invalid private key PEM: {err}"))?;
        match key {
            PrivateKeyDer::Pkcs8(pkcs8) => Self::from_pkcs8_der(pkcs8.secret_pkcs8_der()),
            PrivateKeyDer::Pkcs1(pkcs1) => Self::from_rsa_pkcs1_der(pkcs1.secret_pkcs1_der()),
            PrivateKeyDer::Sec1(sec1) => Self::from_sec1_der(sec1.secret_sec1_der()),
            _ => Err("unsupported private key PEM format".to_owned()),
        }
    }

    /// Parses a managed signing key from PKCS#8 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the DER bytes are invalid or use an unsupported algorithm.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, String> {
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der) {
            let pub_bytes: [u8; 65] = kp
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| "unexpected P-256 public key length".to_owned())?;
            let pem = Zeroizing::new(pem_encode("PRIVATE KEY", der));
            return Ok(Self {
                kind: ManagedKeyKind::EcdsaP256 {
                    pkcs8_der: Zeroizing::new(der.to_vec()),
                    pub_uncompressed: pub_bytes,
                },
                key_type: CertKeyType::P256,
                pem,
            });
        }
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, der) {
            let pub_bytes: [u8; 97] = kp
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| "unexpected P-384 public key length".to_owned())?;
            let pem = Zeroizing::new(pem_encode("PRIVATE KEY", der));
            return Ok(Self {
                kind: ManagedKeyKind::EcdsaP384 {
                    pkcs8_der: Zeroizing::new(der.to_vec()),
                    pub_uncompressed: pub_bytes,
                },
                key_type: CertKeyType::P384,
                pem,
            });
        }
        if let Ok(kp) = Ed25519KeyPair::from_pkcs8(der) {
            let pub_raw: [u8; 32] = kp
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| "unexpected Ed25519 public key length".to_owned())?;
            let pem = Zeroizing::new(pem_encode("PRIVATE KEY", der));
            return Ok(Self {
                kind: ManagedKeyKind::Ed25519 {
                    pkcs8_der: Zeroizing::new(der.to_vec()),
                    pub_raw,
                },
                key_type: CertKeyType::Ed25519,
                pem,
            });
        }
        if let Ok(kp) = RsaKeyPair::from_pkcs8(der) {
            return Self::finish_rsa(Some(Zeroizing::new(der.to_vec())), None, &kp);
        }
        Err("unsupported PKCS#8 private key algorithm (expected P-256, P-384, Ed25519, or RSA)".to_owned())
    }

    fn from_rsa_pkcs1_der(der: &[u8]) -> Result<Self, String> {
        let kp = RsaKeyPair::from_der(der)
            .map_err(|_| "invalid PKCS#1 RSA private key".to_owned())?;
        Self::finish_rsa(None, Some(Zeroizing::new(der.to_vec())), &kp)
    }

    fn finish_rsa(
        pkcs8_der: Option<Zeroizing<Vec<u8>>>,
        pkcs1_der: Option<Zeroizing<Vec<u8>>>,
        kp: &RsaKeyPair,
    ) -> Result<Self, String> {
        let rsa_pub_der = kp.public_key().as_ref().to_vec();
        let (modulus_be, exponent_be) = parse_rsa_public_key_der(&rsa_pub_der)?;
        let bits = kp.public_modulus_len() * 8;
        let key_type = if bits >= 3072 {
            CertKeyType::Rsa4096
        } else {
            CertKeyType::Rsa2048
        };
        let spki = der_seq_vecs(&[
            der_seq_vecs(&[der_oid(OID_RSA_ENCRYPTION), der_null()]),
            der_bit_string(&rsa_pub_der, 0),
        ]);
        let pem = if let Some(ref pkcs8) = pkcs8_der {
            Zeroizing::new(pem_encode("PRIVATE KEY", pkcs8))
        } else if let Some(ref pkcs1) = pkcs1_der {
            Zeroizing::new(pem_encode("RSA PRIVATE KEY", pkcs1))
        } else {
            return Err("missing RSA key bytes".to_owned());
        };
        Ok(Self {
            kind: ManagedKeyKind::Rsa {
                pkcs8_der,
                pkcs1_der,
                rsa_public_der: rsa_pub_der,
                spki_der: spki,
                modulus_be,
                exponent_be,
            },
            key_type,
            pem,
        })
    }

    fn from_sec1_der(der: &[u8]) -> Result<Self, String> {
        if let Ok(kp) = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, der) {
            return Ok(Self {
                kind: ManagedKeyKind::Sec1Ecdsa {
                    curve: CertKeyType::P256,
                    sec1_der: Zeroizing::new(der.to_vec()),
                    pub_uncompressed: kp.public_key().as_ref().to_vec(),
                },
                key_type: CertKeyType::P256,
                pem: Zeroizing::new(pem_encode("EC PRIVATE KEY", der)),
            });
        }
        if let Ok(kp) = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der) {
            return Ok(Self {
                kind: ManagedKeyKind::Sec1Ecdsa {
                    curve: CertKeyType::P384,
                    sec1_der: Zeroizing::new(der.to_vec()),
                    pub_uncompressed: kp.public_key().as_ref().to_vec(),
                },
                key_type: CertKeyType::P384,
                pem: Zeroizing::new(pem_encode("EC PRIVATE KEY", der)),
            });
        }
        Err("unsupported SEC1 EC private key (expected P-256 or P-384)".to_owned())
    }

    #[must_use]
    pub fn key_type(&self) -> CertKeyType {
        self.key_type
    }

    #[must_use]
    pub fn pem_str(&self) -> &str {
        self.pem.as_str()
    }

    #[must_use]
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        match &self.kind {
            ManagedKeyKind::EcdsaP256 { pkcs8_der, .. }
            | ManagedKeyKind::EcdsaP384 { pkcs8_der, .. }
            | ManagedKeyKind::Ed25519 { pkcs8_der, .. } => {
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()))
            }
            ManagedKeyKind::Rsa {
                pkcs8_der,
                pkcs1_der,
                ..
            } => {
                if let Some(pkcs8) = pkcs8_der {
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()))
                } else {
                    PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                        pkcs1_der.as_ref().map_or_else(Vec::new, |v| v.to_vec()),
                    ))
                }
            }
            ManagedKeyKind::Sec1Ecdsa { sec1_der, .. } => {
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(sec1_der.to_vec()))
            }
        }
    }

    /// Converts this managed key into a `rustls` signing key.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying cryptographic provider rejects the key.
    pub fn to_rustls_signing_key(&self) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, String> {
        let der = self.private_key_der();
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&der)
            .map_err(|err| format!("failed to build rustls SigningKey: {err}"))
    }

    #[must_use]
    pub fn spki_der(&self) -> Vec<u8> {
        match &self.kind {
            ManagedKeyKind::EcdsaP256 {
                pub_uncompressed, ..
            } => der_seq_vecs(&[
                der_seq_vecs(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]),
                der_bit_string(pub_uncompressed, 0),
            ]),
            ManagedKeyKind::EcdsaP384 {
                pub_uncompressed, ..
            } => der_seq_vecs(&[
                der_seq_vecs(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_SECP384R1)]),
                der_bit_string(pub_uncompressed, 0),
            ]),
            ManagedKeyKind::Ed25519 { pub_raw, .. } => der_seq_vecs(&[
                der_seq_vecs(&[der_oid(OID_ED25519)]),
                der_bit_string(pub_raw, 0),
            ]),
            ManagedKeyKind::Rsa { spki_der, .. } => spki_der.clone(),
            ManagedKeyKind::Sec1Ecdsa {
                curve,
                pub_uncompressed,
                ..
            } => {
                let curve_oid = match curve {
                    CertKeyType::P256 => OID_PRIME256V1,
                    _ => OID_SECP384R1,
                };
                der_seq_vecs(&[
                    der_seq_vecs(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(curve_oid)]),
                    der_bit_string(pub_uncompressed, 0),
                ])
            }
        }
    }

    #[must_use]
    pub fn public_key_raw_bytes(&self) -> &[u8] {
        match &self.kind {
            ManagedKeyKind::EcdsaP256 {
                pub_uncompressed, ..
            } => pub_uncompressed,
            ManagedKeyKind::EcdsaP384 {
                pub_uncompressed, ..
            } => pub_uncompressed,
            ManagedKeyKind::Ed25519 { pub_raw, .. } => pub_raw,
            ManagedKeyKind::Rsa { rsa_public_der, .. } => rsa_public_der,
            ManagedKeyKind::Sec1Ecdsa {
                pub_uncompressed, ..
            } => pub_uncompressed,
        }
    }

    #[must_use]
    pub fn x509_sig_alg_der(&self) -> Vec<u8> {
        match &self.kind {
            ManagedKeyKind::EcdsaP256 { .. } => der_seq_vecs(&[der_oid(OID_ECDSA_WITH_SHA256)]),
            ManagedKeyKind::EcdsaP384 { .. } => der_seq_vecs(&[der_oid(OID_ECDSA_WITH_SHA384)]),
            ManagedKeyKind::Ed25519 { .. } => der_seq_vecs(&[der_oid(OID_ED25519)]),
            ManagedKeyKind::Rsa { .. } => der_seq_vecs(&[der_oid(OID_SHA256_WITH_RSA), der_null()]),
            ManagedKeyKind::Sec1Ecdsa { curve, .. } => match curve {
                CertKeyType::P256 => der_seq_vecs(&[der_oid(OID_ECDSA_WITH_SHA256)]),
                _ => der_seq_vecs(&[der_oid(OID_ECDSA_WITH_SHA384)]),
            },
        }
    }

    /// Signs `tbs` bytes with the X.509 signature algorithm corresponding to this key.
    ///
    /// # Errors
    ///
    /// Returns an error if loading the private key or computing the signature fails.
    pub fn sign_x509(&self, tbs: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        match &self.kind {
            ManagedKeyKind::EcdsaP256 { pkcs8_der, .. } => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der)
                    .map_err(|_| "failed to load P-256 key for signing".to_owned())?;
                kp.sign(&rng, tbs)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| "P-256 signing failed".to_owned())
            }
            ManagedKeyKind::EcdsaP384 { pkcs8_der, .. } => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_der)
                    .map_err(|_| "failed to load P-384 key for signing".to_owned())?;
                kp.sign(&rng, tbs)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| "P-384 signing failed".to_owned())
            }
            ManagedKeyKind::Ed25519 { pkcs8_der, .. } => {
                let kp = Ed25519KeyPair::from_pkcs8(pkcs8_der)
                    .map_err(|_| "failed to load Ed25519 key for signing".to_owned())?;
                Ok(kp.sign(tbs).as_ref().to_vec())
            }
            ManagedKeyKind::Rsa {
                pkcs8_der,
                pkcs1_der,
                ..
            } => {
                let kp = if let Some(pkcs8) = pkcs8_der {
                    RsaKeyPair::from_pkcs8(pkcs8)
                } else {
                    RsaKeyPair::from_der(pkcs1_der.as_ref().map_or(&[][..], |v| v.as_slice()))
                }
                .map_err(|_| "failed to load RSA key for signing".to_owned())?;
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, tbs, &mut sig)
                    .map_err(|_| "RSA signing failed".to_owned())?;
                Ok(sig)
            }
            ManagedKeyKind::Sec1Ecdsa {
                curve, sec1_der, ..
            } => {
                let alg = match curve {
                    CertKeyType::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
                    _ => &ECDSA_P384_SHA384_ASN1_SIGNING,
                };
                let kp = EcdsaKeyPair::from_private_key_der(alg, sec1_der)
                    .map_err(|_| "failed to load SEC1 EC key for signing".to_owned())?;
                kp.sign(&rng, tbs)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| "EC SEC1 signing failed".to_owned())
            }
        }
    }

    #[must_use]
    pub fn jws_alg_name(&self) -> &'static str {
        match &self.kind {
            ManagedKeyKind::EcdsaP256 { .. } => "ES256",
            ManagedKeyKind::EcdsaP384 { .. } => "ES384",
            ManagedKeyKind::Ed25519 { .. } => "EdDSA",
            ManagedKeyKind::Rsa { .. } => "RS256",
            ManagedKeyKind::Sec1Ecdsa { curve, .. } => match curve {
                CertKeyType::P256 => "ES256",
                _ => "ES384",
            },
        }
    }

    /// Returns RFC 7638 canonical JWK JSON (alphabetical keys, no whitespace).
    #[must_use]
    pub fn jwk_json(&self) -> String {
        match &self.kind {
            ManagedKeyKind::EcdsaP256 {
                pub_uncompressed, ..
            } => {
                let x = Base64UrlUnpadded::encode_string(&pub_uncompressed[1..33]);
                let y = Base64UrlUnpadded::encode_string(&pub_uncompressed[33..65]);
                format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            ManagedKeyKind::EcdsaP384 {
                pub_uncompressed, ..
            } => {
                let x = Base64UrlUnpadded::encode_string(&pub_uncompressed[1..49]);
                let y = Base64UrlUnpadded::encode_string(&pub_uncompressed[49..97]);
                format!(r#"{{"crv":"P-384","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            ManagedKeyKind::Ed25519 { pub_raw, .. } => {
                let x = Base64UrlUnpadded::encode_string(pub_raw);
                format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#)
            }
            ManagedKeyKind::Rsa {
                modulus_be,
                exponent_be,
                ..
            } => {
                let e = Base64UrlUnpadded::encode_string(exponent_be);
                let n = Base64UrlUnpadded::encode_string(modulus_be);
                format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#)
            }
            ManagedKeyKind::Sec1Ecdsa {
                curve,
                pub_uncompressed,
                ..
            } => {
                let (crv, coord_len) = match curve {
                    CertKeyType::P256 => ("P-256", 32),
                    _ => ("P-384", 48),
                };
                let x = pub_uncompressed
                    .get(1..=coord_len)
                    .map_or_default(Base64UrlUnpadded::encode_string);
                let y = pub_uncompressed
                    .get(1 + coord_len..=2 * coord_len)
                    .map_or_default(Base64UrlUnpadded::encode_string);
                format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
        }
    }

    /// Returns RFC 7638 JWK Thumbprint (base64url unpadded SHA-256).
    #[must_use]
    pub fn jwk_thumbprint_b64url(&self) -> String {
        let jwk = self.jwk_json();
        let digest = digest::digest(&SHA256, jwk.as_bytes());
        Base64UrlUnpadded::encode_string(digest.as_ref())
    }

    /// Computes a JWS signature over `signing_input`.
    ///
    /// # Errors
    ///
    /// Returns an error if loading the private key or computing the signature fails.
    pub fn sign_jws(&self, signing_input: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        match &self.kind {
            ManagedKeyKind::EcdsaP256 { pkcs8_der, .. } => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
                    .map_err(|_| "failed to load P-256 JWS key".to_owned())?;
                kp.sign(&rng, signing_input)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| "ES256 signing failed".to_owned())
            }
            ManagedKeyKind::EcdsaP384 { pkcs8_der, .. } => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8_der)
                    .map_err(|_| "failed to load P-384 JWS key".to_owned())?;
                kp.sign(&rng, signing_input)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| "ES384 signing failed".to_owned())
            }
            ManagedKeyKind::Ed25519 { pkcs8_der, .. } => {
                let kp = Ed25519KeyPair::from_pkcs8(pkcs8_der)
                    .map_err(|_| "failed to load Ed25519 JWS key".to_owned())?;
                Ok(kp.sign(signing_input).as_ref().to_vec())
            }
            ManagedKeyKind::Rsa { .. } => self.sign_x509(signing_input),
            ManagedKeyKind::Sec1Ecdsa {
                curve, sec1_der, ..
            } => {
                let alg = match curve {
                    CertKeyType::P256 => &ECDSA_P256_SHA256_FIXED_SIGNING,
                    _ => &ECDSA_P384_SHA384_FIXED_SIGNING,
                };
                let kp = EcdsaKeyPair::from_private_key_der(alg, sec1_der)
                    .map_err(|_| "failed to load SEC1 JWS key".to_owned())?;
                kp.sign(&rng, signing_input)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| "EC SEC1 JWS signing failed".to_owned())
            }
        }
    }

    /// Builds a flattened ACME JWS JSON envelope.
    ///
    /// # Errors
    ///
    /// Returns an error if JWS signing fails.
    pub fn build_acme_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload_json: Option<&str>,
    ) -> Result<String, String> {
        let mut protected = String::from(r#"{"alg":"#);
        push_json_str(&mut protected, self.jws_alg_name());
        if let Some(kid_url) = kid {
            protected.push_str(r#","kid":"#);
            push_json_str(&mut protected, kid_url);
        } else {
            protected.push_str(r#","jwk":"#);
            protected.push_str(&self.jwk_json());
        }
        protected.push_str(r#","nonce":"#);
        push_json_str(&mut protected, nonce);
        protected.push_str(r#","url":"#);
        push_json_str(&mut protected, url);
        protected.push('}');

        let protected_b64 = Base64UrlUnpadded::encode_string(protected.as_bytes());
        let payload_b64 = match payload_json {
            Some(p) => Base64UrlUnpadded::encode_string(p.as_bytes()),
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = self.sign_jws(signing_input.as_bytes())?;
        let sig_b64 = Base64UrlUnpadded::encode_string(&sig);
        Ok(format!(
            r#"{{"protected":"{protected_b64}","payload":"{payload_b64}","signature":"{sig_b64}"}}"#
        ))
    }

    /// Builds an ACME External Account Binding (EAB) JWS JSON payload.
    ///
    /// # Errors
    ///
    /// Returns an error if the base64url HMAC key is invalid.
    pub fn build_eab_jws_json(
        &self,
        new_account_url: &str,
        eab_kid: &str,
        eab_hmac_key_b64url: &str,
    ) -> Result<String, String> {
        let hmac_raw = decode_eab_hmac_key(eab_hmac_key_b64url)?;
        let mut protected = String::from(r#"{"alg":"HS256","kid":"#);
        push_json_str(&mut protected, eab_kid);
        protected.push_str(r#","url":"#);
        push_json_str(&mut protected, new_account_url);
        protected.push('}');
        let protected_b64 = Base64UrlUnpadded::encode_string(protected.as_bytes());
        let payload_b64 = Base64UrlUnpadded::encode_string(self.jwk_json().as_bytes());
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &hmac_raw);
        let tag = hmac::sign(&mac_key, signing_input.as_bytes());
        let sig_b64 = Base64UrlUnpadded::encode_string(tag.as_ref());
        Ok(format!(
            r#"{{"protected":"{protected_b64}","payload":"{payload_b64}","signature":"{sig_b64}"}}"#
        ))
    }
}

fn decode_eab_hmac_key(raw: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = raw.trim().trim_end_matches('=');
    let url_safe: String = trimmed
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    Base64UrlUnpadded::decode_vec(&url_safe)
        .map(Zeroizing::new)
        .map_err(|_| "invalid ACME EAB hmacKey (expected base64url)".to_owned())
}

fn parse_rsa_public_key_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut seq = DerReader::new(der);
    let body = seq.expect_tag(TAG_SEQUENCE)?;
    let mut inner = DerReader::new(body);
    let n = inner.expect_tag(TAG_INTEGER)?;
    let e = inner.expect_tag(TAG_INTEGER)?;
    let trim = |b: &[u8]| -> Vec<u8> {
        let pos = b
            .iter()
            .position(|&x| x != 0)
            .unwrap_or_else(|| b.len().saturating_sub(1));
        b.get(pos..).unwrap_or_default().to_vec()
    };
    Ok((trim(n), trim(e)))
}

fn random_positive_serial() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| "failed to generate X.509 serial number".to_owned())?;
    serial[0] = (serial[0] & 0x7F) | 0x40;
    Ok(serial.to_vec())
}

fn encode_cn_name(cn: &str) -> Vec<u8> {
    if cn.is_empty() || cn.len() > 64 || cn.parse::<std::net::IpAddr>().is_ok() {
        return der_seq_parts(&[]);
    }
    let atv = der_seq_vecs(&[der_oid(OID_COMMON_NAME), der_tlv(TAG_UTF8_STRING, cn.as_bytes())]);
    der_seq_vecs(&[der_set(&atv)])
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SanEntry {
    Dns(String),
    Ip(std::net::IpAddr),
}

fn encode_san_extension_body(sans: &[SanEntry]) -> Vec<u8> {
    let mut entries = Vec::with_capacity(sans.len());
    for entry in sans {
        match entry {
            SanEntry::Dns(dns) => entries.push(der_tlv(0x82, dns.as_bytes())),
            SanEntry::Ip(std::net::IpAddr::V4(v4)) => entries.push(der_tlv(0x87, &v4.octets())),
            SanEntry::Ip(std::net::IpAddr::V6(v6)) => entries.push(der_tlv(0x87, &v6.octets())),
        }
    }
    der_seq_vecs(&entries)
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut fields = Vec::with_capacity(3);
    fields.push(der_oid(oid));
    if critical {
        fields.push(der_bool(true));
    }
    fields.push(der_tlv(TAG_OCTET_STRING, value_der));
    der_seq_vecs(&fields)
}

pub struct ValidatedLocalCa {
    pub ca_certs_der: Vec<CertificateDer<'static>>,
    ca_subject_raw: Vec<u8>,
    ca_ski: Vec<u8>,
    ca_key: ManagedSigningKey,
}

/// Validates and loads a local CA certificate/key pair using the system clock.
///
/// # Errors
///
/// Returns an error if parsing fails, the CA certificate is invalid/expired,
/// lacks CA constraints or `keyCertSign`, or does not match the private key.
pub fn validate_and_load_local_ca(
    ca_cert_pem: &str,
    ca_key_pem: &str,
) -> Result<ValidatedLocalCa, String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    validate_and_load_local_ca_at(ca_cert_pem, ca_key_pem, now_unix)
}

/// Validates and loads a local CA certificate/key pair at `now_unix`.
///
/// # Errors
///
/// Returns an error if parsing fails, the CA certificate is invalid/expired,
/// lacks CA constraints or `keyCertSign`, or does not match the private key.
pub fn validate_and_load_local_ca_at(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    now_unix: u64,
) -> Result<ValidatedLocalCa, String> {
    let ca_certs_der = raw_tls_config::certificates(ca_cert_pem.as_bytes(), 16)
        .map_err(|err| format!("failed to parse localCa certificate PEM: {err}"))?;
    let leaf_ca = ca_certs_der
        .first()
        .ok_or_else(|| "localCa certificate PEM contains no certificates".to_owned())?;
    let (nb, na) = cert_validity_unix(leaf_ca.as_ref())
        .ok_or_else(|| "failed extracting localCa certificate validity".to_owned())?;
    if now_unix < nb {
        return Err("localCa certificate is not yet valid".to_owned());
    }
    if now_unix >= na {
        return Err("localCa certificate has expired".to_owned());
    }
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf_ca.as_ref())
        .map_err(|err| format!("invalid localCa X.509 certificate: {err}"))?;
    let basic = parsed
        .basic_constraints()
        .map_err(|err| format!("invalid localCa BasicConstraints: {err}"))?
        .ok_or_else(|| "localCa certificate lacks BasicConstraints CA=true".to_owned())?;
    if !basic.value.ca {
        return Err("localCa certificate must have BasicConstraints CA=true".to_owned());
    }
    if let Ok(Some(ku)) = parsed.key_usage()
        && !ku.value.key_cert_sign()
    {
        return Err("localCa certificate KeyUsage forbids keyCertSign".to_owned());
    }
    let ca_key = ManagedSigningKey::from_pem_str(ca_key_pem)?;
    if parsed.public_key().raw != ca_key.spki_der().as_slice() {
        return Err("localCa private key does not match caCert public key".to_owned());
    }
    let ca_subject_raw = parsed.tbs_certificate.subject.as_raw().to_vec();
    let ca_ski = match parsed.get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER) {
        Ok(Some(ext)) => {
            if let Ok((_, skid)) = DerReader::new(ext.value).read_tlv() {
                skid.to_vec()
            } else {
                sha1_20_bytes(ca_key.public_key_raw_bytes())
            }
        }
        _ => sha1_20_bytes(ca_key.public_key_raw_bytes()),
    };
    Ok(ValidatedLocalCa {
        ca_certs_der,
        ca_subject_raw,
        ca_ski,
        ca_key,
    })
}

fn sha1_20_bytes(data: &[u8]) -> Vec<u8> {
    digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

/// Issues a short-lived leaf certificate signed by `ca` using the current system time.
///
/// # Errors
///
/// Returns an error if key/serial generation or X.509 signing fails.
pub fn sign_local_ca_leaf(
    ca: &ValidatedLocalCa,
    server_name: &str,
    validity_secs: u64,
    key_type: CertKeyType,
    sans: &[SanEntry],
) -> Result<(CertificateDer<'static>, ManagedSigningKey), String> {
    sign_local_ca_leaf_at(ca, server_name, validity_secs, key_type, sans, now_unix_secs())
}

/// Issues a short-lived leaf certificate signed by `ca` anchored at `now`.
///
/// # Errors
///
/// Returns an error if key/serial generation or X.509 signing fails.
pub fn sign_local_ca_leaf_at(
    ca: &ValidatedLocalCa,
    server_name: &str,
    validity_secs: u64,
    key_type: CertKeyType,
    sans: &[SanEntry],
    now: u64,
) -> Result<(CertificateDer<'static>, ManagedSigningKey), String> {
    let leaf_key = ManagedSigningKey::generate(key_type)?;
    let serial = random_positive_serial()?;
    let not_before = now.saturating_sub(60);
    let not_after = now.saturating_add(validity_secs);

    let bc_ext = der_extension(OID_EXT_BASIC_CONSTRAINTS, true, &der_seq_parts(&[]));
    let ku_bits = match key_type {
        CertKeyType::Rsa2048 | CertKeyType::Rsa4096 => der_bit_string(&[0xA0], 5), // digitalSignature | keyEncipherment
        _ => der_bit_string(&[0x80], 7), // digitalSignature
    };
    let ku_ext = der_extension(OID_EXT_KEY_USAGE, true, &ku_bits);
    let eku_ext = der_extension(
        OID_EXT_EKU,
        false,
        &der_seq_vecs(&[der_oid(OID_KP_SERVER_AUTH)]),
    );
    let leaf_ski = sha1_20_bytes(leaf_key.public_key_raw_bytes());
    let ski_ext = der_extension(OID_EXT_SKI, false, &der_tlv(TAG_OCTET_STRING, &leaf_ski));
    let aki_ext = der_extension(
        OID_EXT_AKI,
        false,
        &der_seq_vecs(&[der_tlv(0x80, &ca.ca_ski)]),
    );
    let san_body = encode_san_extension_body(sans);
    let cn_name = encode_cn_name(server_name);
    let san_critical = cn_name.len() == 2;
    let san_ext = der_extension(OID_EXT_SAN, san_critical, &san_body);
    let extensions = der_tlv(
        0xA3,
        &der_seq_vecs(&[bc_ext, ku_ext, eku_ext, ski_ext, aki_ext, san_ext]),
    );

    let sig_alg = ca.ca_key.x509_sig_alg_der();
    let validity = der_seq_vecs(&[der_x509_time(not_before), der_x509_time(not_after)]);
    let tbs = der_seq_vecs(&[
        der_tlv(0xA0, &der_integer_u8(2)), // v3
        der_integer_unsigned(&serial),
        sig_alg.clone(),
        ca.ca_subject_raw.clone(),
        validity,
        cn_name,
        leaf_key.spki_der(),
        extensions,
    ]);
    let sig = ca.ca_key.sign_x509(&tbs)?;
    let cert_der = der_seq_vecs(&[tbs, sig_alg, der_bit_string(&sig, 0)]);
    Ok((CertificateDer::from(cert_der), leaf_key))
}

/// Builds a self-signed RFC 8737 / RFC 8738 `tls-alpn-01` validation certificate.
///
/// # Errors
///
/// Returns an error if key/serial generation or certificate signing fails.
pub fn build_tls_alpn01_challenge_cert(
    san: &SanEntry,
    key_authorization: &str,
) -> Result<(CertificateDer<'static>, ManagedSigningKey), String> {
    build_tls_alpn01_challenge_cert_at(san, key_authorization, now_unix_secs())
}

/// Builds a self-signed RFC 8737 / RFC 8738 `tls-alpn-01` validation certificate at `now`.
///
/// # Errors
///
/// Returns an error if key/serial generation or certificate signing fails.
pub fn build_tls_alpn01_challenge_cert_at(
    san: &SanEntry,
    key_authorization: &str,
    now: u64,
) -> Result<(CertificateDer<'static>, ManagedSigningKey), String> {
    let key = ManagedSigningKey::generate(CertKeyType::P256)?;
    let serial = random_positive_serial()?;
    let not_before = now.saturating_sub(60);
    let not_after = now.saturating_add(86_400);

    let name = encode_cn_name("acme-tls-alpn-01");
    let san_ext = der_extension(OID_EXT_SAN, false, &encode_san_extension_body(std::slice::from_ref(san)));
    let ka_digest = digest::digest(&SHA256, key_authorization.as_bytes());
    let acme_val_ext = der_extension(
        OID_EXT_ACME_VALIDATION,
        true,
        &der_tlv(TAG_OCTET_STRING, ka_digest.as_ref()),
    );
    let extensions = der_tlv(0xA3, &der_seq_vecs(&[san_ext, acme_val_ext]));
    let sig_alg = key.x509_sig_alg_der();
    let validity = der_seq_vecs(&[der_x509_time(not_before), der_x509_time(not_after)]);
    let tbs = der_seq_vecs(&[
        der_tlv(0xA0, &der_integer_u8(2)),
        der_integer_unsigned(&serial),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        key.spki_der(),
        extensions,
    ]);
    let sig = key.sign_x509(&tbs)?;
    let cert_der = der_seq_vecs(&[tbs, sig_alg, der_bit_string(&sig, 0)]);
    Ok((CertificateDer::from(cert_der), key))
}

/// Builds a PKCS#10 DER Certificate Signing Request with `subjectAltName`.
///
/// # Errors
///
/// Returns an error if signing the CSR fails.
pub fn build_csr(key: &ManagedSigningKey, sans: &[SanEntry]) -> Result<Vec<u8>, String> {
    let common_name = sans.first().map_or("", |s| match s {
        SanEntry::Dns(d) => d.as_str(),
        SanEntry::Ip(_) => "",
    });
    let subject = encode_cn_name(common_name);
    let san_ext = der_extension(OID_EXT_SAN, false, &encode_san_extension_body(sans));
    let ext_req_attr = der_seq_vecs(&[
        der_oid(OID_EXTENSION_REQUEST),
        der_set(&der_seq_vecs(&[san_ext])),
    ]);
    let attrs = der_tlv(0xA0, &ext_req_attr);
    let info = der_seq_vecs(&[
        der_integer_u8(0),
        subject,
        key.spki_der(),
        attrs,
    ]);
    let sig_alg = key.x509_sig_alg_der();
    let sig = key.sign_x509(&info)?;
    Ok(der_seq_vecs(&[info, sig_alg, der_bit_string(&sig, 0)]))
}

/// Converts a domain/wildcard pattern or concrete domain/IP to SAN entry.
#[must_use]
pub fn san_from_domain_pattern(pattern: &DomainPatternPlan) -> SanEntry {
    SanEntry::Dns(pattern.as_pattern_string())
}

/// Computes RFC 9773 ARI `CertID` `<base64url(AKI.keyIdentifier)>.<base64url(serialNumber)>`.
#[must_use]
pub fn compute_ari_cert_id(leaf_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf_der).ok()?;
    let serial_bytes = cert.tbs_certificate.raw_serial();
    let aki_ext = cert
        .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
        .ok()??;
    let mut seq = DerReader::new(aki_ext.value);
    let body = seq.expect_tag(TAG_SEQUENCE).ok()?;
    let mut inner = DerReader::new(body);
    let mut aki_key_id: Option<&[u8]> = None;
    while !inner.is_empty() {
        let (tag, val) = inner.read_tlv().ok()?;
        if tag == 0x80 {
            aki_key_id = Some(val);
            break;
        }
    }
    let aki = aki_key_id?;
    Some(format!(
        "{}.{}",
        Base64UrlUnpadded::encode_string(aki),
        Base64UrlUnpadded::encode_string(serial_bytes)
    ))
}

/// Extracts notBefore and notAfter UNIX seconds from a DER certificate.
#[must_use]
pub fn cert_validity_unix(cert_der: &[u8]) -> Option<(u64, u64)> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let nb = u64::try_from(cert.validity().not_before.timestamp()).ok()?;
    let na = u64::try_from(cert.validity().not_after.timestamp()).ok()?;
    Some((nb, na))
}

/// Extracts the first AIA `id-ad-ocsp` responder HTTP/HTTPS URL from a DER certificate.
#[must_use]
pub fn extract_ocsp_responder_url(leaf_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf_der).ok()?;
    let ext = cert
        .get_extension_unique(&x509_parser::oid_registry::OID_PKIX_AUTHORITY_INFO_ACCESS)
        .ok()??;
    let mut seq = DerReader::new(ext.value);
    let body = seq.expect_tag(TAG_SEQUENCE).ok()?;
    let mut list = DerReader::new(body);
    while !list.is_empty() {
        let ad_body = list.expect_tag(TAG_SEQUENCE).ok()?;
        let mut ad = DerReader::new(ad_body);
        let oid = ad.expect_tag(TAG_OID).ok()?;
        let (loc_tag, loc_val) = ad.read_tlv().ok()?;
        if oid == OID_AD_OCSP
            && loc_tag == 0x86
            && let Ok(url) = std::str::from_utf8(loc_val)
            && (url.starts_with("http://") || url.starts_with("https://"))
        {
            return Some(url.to_owned());
        }
    }
    None
}

/// Finds the issuing CA certificate for `leaf_der` inside `chain`.
#[must_use]
pub fn find_issuer_in_chain<'a>(
    leaf_der: &[u8],
    chain: &'a [CertificateDer<'static>],
) -> Option<&'a CertificateDer<'static>> {
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der).ok()?;
    let leaf_issuer = leaf.tbs_certificate.issuer.as_raw();
    for candidate in chain.iter().skip(1) {
        if let Ok((_, cand)) = x509_parser::parse_x509_certificate(candidate.as_ref())
            && cand.tbs_certificate.subject.as_raw() == leaf_issuer
        {
            return Some(candidate);
        }
    }
    None
}

/// Builds an RFC 6960 DER `OCSPRequest` for `(leaf_der, issuer_der)`.
///
/// # Errors
///
/// Returns an error if either certificate cannot be parsed as X.509 DER.
pub fn build_ocsp_request(leaf_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|err| format!("invalid leaf cert for OCSP: {err}"))?;
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der)
        .map_err(|err| format!("invalid issuer cert for OCSP: {err}"))?;

    let issuer_name_hash = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, issuer.tbs_certificate.subject.as_raw());
    let issuer_key_hash = digest::digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        issuer.tbs_certificate.subject_pki.subject_public_key.data.as_ref(),
    );
    let cert_id = der_seq_vecs(&[
        der_seq_vecs(&[der_oid(OID_SHA1), der_null()]),
        der_tlv(TAG_OCTET_STRING, issuer_name_hash.as_ref()),
        der_tlv(TAG_OCTET_STRING, issuer_key_hash.as_ref()),
        der_tlv(TAG_INTEGER, leaf.tbs_certificate.raw_serial()),
    ]);
    let req = der_seq_vecs(&[cert_id]);
    let tbs_req = der_seq_vecs(&[der_seq_vecs(&[req])]);
    Ok(der_seq_vecs(&[tbs_req]))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedOcspResponse {
    pub der: Vec<u8>,
    pub produced_at_unix: u64,
    pub next_update_unix: Option<u64>,
}

/// Verifies an RFC 6960 `OCSPResponse` signature, `CertID` binding, `good` status, and timestamps.
///
/// # Errors
///
/// Returns an error if the OCSP response is malformed, unsuccessful, revoked/non-good,
/// expired, missing a matching `SingleResponse`, or fails signature verification.
pub fn verify_ocsp_response(
    resp_der: &[u8],
    leaf_der: &[u8],
    issuer_der: &[u8],
    now_unix: u64,
) -> Result<VerifiedOcspResponse, String> {
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der)
        .map_err(|err| format!("invalid leaf cert for OCSP verify: {err}"))?;
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der)
        .map_err(|err| format!("invalid issuer cert for OCSP verify: {err}"))?;

    let mut top = DerReader::new(resp_der);
    let top_body = top.expect_tag(TAG_SEQUENCE)?;
    let mut ocsp_resp = DerReader::new(top_body);
    let status = ocsp_resp.expect_tag(TAG_ENUMERATED)?;
    if status != [0] {
        return Err(format!("OCSP response status unsuccessful: {status:?}"));
    }
    let resp_bytes_wrap = ocsp_resp.expect_tag(0xA0)?;
    let mut wrap_r = DerReader::new(resp_bytes_wrap);
    let resp_bytes_body = wrap_r.expect_tag(TAG_SEQUENCE)?;
    let mut rb = DerReader::new(resp_bytes_body);
    let oid = rb.expect_tag(TAG_OID)?;
    if oid != OID_OCSP_BASIC {
        return Err("unsupported OCSP responseType (expected id-pkix-ocsp-basic)".to_owned());
    }
    let basic_octets = rb.expect_tag(TAG_OCTET_STRING)?;
    let mut basic_seq = DerReader::new(basic_octets);
    let basic_body = basic_seq.expect_tag(TAG_SEQUENCE)?;
    let mut basic = DerReader::new(basic_body);
    let (tbs_tag, tbs_raw, tbs_body) = basic.read_tlv_with_raw()?;
    if tbs_tag != TAG_SEQUENCE {
        return Err("invalid OCSP ResponseData".to_owned());
    }
    let sig_alg_body = basic.expect_tag(TAG_SEQUENCE)?;
    let sig_bits = basic.expect_tag(TAG_BIT_STRING)?;
    let Some((&0, sig_bytes)) = sig_bits.split_first() else {
        return Err("invalid OCSP signature BIT STRING".to_owned());
    };
    let mut responder_certs: Vec<&[u8]> = Vec::new();
    if !basic.is_empty() && basic.peek_tag() == Some(0xA0) {
        let certs_wrap = basic.expect_tag(0xA0)?;
        let mut cw = DerReader::new(certs_wrap);
        let certs_seq = cw.expect_tag(TAG_SEQUENCE)?;
        let mut cl = DerReader::new(certs_seq);
        while !cl.is_empty() {
            let (ctag, craw, _) = cl.read_tlv_with_raw()?;
            if ctag != TAG_SEQUENCE {
                return Err("invalid cert in OCSP BasicResponse.certs".to_owned());
            }
            responder_certs.push(craw);
        }
    }

    // Parse ResponseData
    let mut rd = DerReader::new(tbs_body);
    if rd.peek_tag() == Some(0xA0) {
        let _ = rd.read_tlv()?;
    }
    let (rid_tag, rid_body) = rd.read_tlv()?;
    let (pa_tag, pa_body) = rd.read_tlv()?;
    let produced_at_unix = parse_asn1_time_secs(pa_tag, pa_body)?;
    let responses_seq = rd.expect_tag(TAG_SEQUENCE)?;

    let matched_next_update = find_matching_ocsp_single_response(responses_seq, &leaf, &issuer, now_unix)?;

    // Determine signing key (issuer directly, or delegated OCSP responder cert signed by issuer)
    let issuer_spki_bits = issuer.tbs_certificate.subject_pki.subject_public_key.data.as_ref();
    let issuer_spki_alg_oid = extract_alg_oid_from_spki_params(issuer.tbs_certificate.subject_pki.raw);
    let verified = if responder_id_matches(&issuer, rid_tag, rid_body) {
        verify_signature_by_oid(
            sig_alg_body,
            issuer_spki_bits,
            issuer_spki_alg_oid.as_deref(),
            tbs_raw,
            sig_bytes,
        )?
    } else {
        verify_delegated_ocsp_responder(&DelegatedOcspVerify {
            responder_certs: &responder_certs,
            rid_tag,
            rid_body,
            issuer_spki_bits,
            issuer_spki_alg_oid: issuer_spki_alg_oid.as_deref(),
            sig_alg_body,
            tbs_raw,
            sig_bytes,
            now_unix,
        })?
    };

    if !verified {
        return Err("OCSP response signature verification failed".to_owned());
    }

    Ok(VerifiedOcspResponse {
        der: resp_der.to_vec(),
        produced_at_unix,
        next_update_unix: matched_next_update,
    })
}

fn find_matching_ocsp_single_response(
    responses_seq: &[u8],
    leaf: &x509_parser::certificate::X509Certificate<'_>,
    issuer: &x509_parser::certificate::X509Certificate<'_>,
    now_unix: u64,
) -> Result<Option<u64>, String> {
    let leaf_serial = leaf.tbs_certificate.raw_serial();
    let issuer_name_raw = issuer.tbs_certificate.subject.as_raw();
    let issuer_spki_bits = issuer.tbs_certificate.subject_pki.subject_public_key.data.as_ref();
    let expected_name_sha1 = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, issuer_name_raw);
    let expected_key_sha1 = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, issuer_spki_bits);
    let expected_name_sha256 = digest::digest(&SHA256, issuer_name_raw);
    let expected_key_sha256 = digest::digest(&SHA256, issuer_spki_bits);

    let mut rlist = DerReader::new(responses_seq);
    while !rlist.is_empty() {
        let sr_body = rlist.expect_tag(TAG_SEQUENCE)?;
        let mut sr = DerReader::new(sr_body);
        let cid_body = sr.expect_tag(TAG_SEQUENCE)?;
        let mut cid = DerReader::new(cid_body);
        let hash_alg_body = cid.expect_tag(TAG_SEQUENCE)?;
        let mut ha = DerReader::new(hash_alg_body);
        let hash_oid = ha.expect_tag(TAG_OID)?;
        let cid_name_hash = cid.expect_tag(TAG_OCTET_STRING)?;
        let cid_key_hash = cid.expect_tag(TAG_OCTET_STRING)?;
        let cid_serial = cid.expect_tag(TAG_INTEGER)?;

        let cert_id_matches = if cid_serial != leaf_serial {
            false
        } else if hash_oid == OID_SHA1 {
            cid_name_hash == expected_name_sha1.as_ref() && cid_key_hash == expected_key_sha1.as_ref()
        } else {
            hash_oid == OID_SHA256
                && cid_name_hash == expected_name_sha256.as_ref()
                && cid_key_hash == expected_key_sha256.as_ref()
        };

        let (st_tag, _st_body) = sr.read_tlv()?;
        let (tu_tag, tu_body) = sr.read_tlv()?;
        let this_update = parse_asn1_time_secs(tu_tag, tu_body)?;
        let mut next_update = None;
        if !sr.is_empty() && sr.peek_tag() == Some(0xA0) {
            let nu_wrap = sr.expect_tag(0xA0)?;
            let mut nw = DerReader::new(nu_wrap);
            let (nu_tag, nu_body) = nw.read_tlv()?;
            next_update = Some(parse_asn1_time_secs(nu_tag, nu_body)?);
        }

        if cert_id_matches {
            if st_tag == 0xA1 {
                return Err("OCSP status reported certificate as revoked".to_owned());
            }
            if st_tag != 0x80 {
                return Err(format!("OCSP status not good (tag=0x{st_tag:02x})"));
            }
            if this_update > now_unix + 300 {
                return Err("OCSP thisUpdate is in the future".to_owned());
            }
            if let Some(nu) = next_update
                && nu <= now_unix
            {
                return Err("OCSP response nextUpdate already expired".to_owned());
            }
            return Ok(next_update);
        }
    }
    Err("OCSP response contains no matching SingleResponse for leaf certificate".to_owned())
}

struct DelegatedOcspVerify<'a> {
    responder_certs: &'a [&'a [u8]],
    rid_tag: u8,
    rid_body: &'a [u8],
    issuer_spki_bits: &'a [u8],
    issuer_spki_alg_oid: Option<&'a [u8]>,
    sig_alg_body: &'a [u8],
    tbs_raw: &'a [u8],
    sig_bytes: &'a [u8],
    now_unix: u64,
}

fn verify_delegated_ocsp_responder(ctx: &DelegatedOcspVerify<'_>) -> Result<bool, String> {
    for &cand_der in ctx.responder_certs {
        let Ok((_, cand)) = x509_parser::parse_x509_certificate(cand_der) else {
            continue;
        };
        if !responder_id_matches(&cand, ctx.rid_tag, ctx.rid_body) {
            continue;
        }
        // Verify delegated responder has OCSPSigning EKU and valid signature from issuer
        let has_ocsp_eku = cand
            .extended_key_usage()
            .ok()
            .flatten()
            .is_some_and(|eku| eku.value.ocsp_signing);
        if !has_ocsp_eku {
            continue;
        }
        let valid_window = cert_validity_unix(cand_der)
            .is_some_and(|(nb, na)| ctx.now_unix >= nb.saturating_sub(300) && ctx.now_unix <= na);
        if !valid_window {
            continue;
        }
        // Verify cand certificate was signed by issuer
        let mut cert_seq = DerReader::new(cand_der);
        let Ok(cert_body) = cert_seq.expect_tag(TAG_SEQUENCE) else {
            continue;
        };
        let mut cb = DerReader::new(cert_body);
        let Ok((_, cand_tbs_raw, _)) = cb.read_tlv_with_raw() else {
            continue;
        };
        let Ok(cand_sig_alg_body) = cb.expect_tag(TAG_SEQUENCE) else {
            continue;
        };
        let Ok(cand_sig_bits) = cb.expect_tag(TAG_BIT_STRING) else {
            continue;
        };
        let Some((&0, cand_sig_bytes)) = cand_sig_bits.split_first() else {
            continue;
        };
        if !verify_signature_by_oid(
            cand_sig_alg_body,
            ctx.issuer_spki_bits,
            ctx.issuer_spki_alg_oid,
            cand_tbs_raw,
            cand_sig_bytes,
        )
        .unwrap_or(false)
        {
            continue;
        }
        let cand_bits = cand.tbs_certificate.subject_pki.subject_public_key.data.as_ref();
        let cand_alg_oid = extract_alg_oid_from_spki_params(cand.tbs_certificate.subject_pki.raw);
        if verify_signature_by_oid(
            ctx.sig_alg_body,
            cand_bits,
            cand_alg_oid.as_deref(),
            ctx.tbs_raw,
            ctx.sig_bytes,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn responder_id_matches(cert: &x509_parser::certificate::X509Certificate<'_>, rid_tag: u8, rid_body: &[u8]) -> bool {
    match rid_tag {
        0xA1 => cert.tbs_certificate.subject.as_raw() == rid_body,
        0xA2 => {
            let mut ok_r = DerReader::new(rid_body);
            let Ok(hash) = ok_r.expect_tag(TAG_OCTET_STRING) else {
                return false;
            };
            let key_hash = digest::digest(
                &SHA1_FOR_LEGACY_USE_ONLY,
                cert.tbs_certificate.subject_pki.subject_public_key.data.as_ref(),
            );
            hash == key_hash.as_ref()
        }
        _ => false,
    }
}

fn extract_alg_oid_from_spki_params(spki_raw: &[u8]) -> Option<Vec<u8>> {
    let mut s = DerReader::new(spki_raw);
    let body = s.expect_tag(TAG_SEQUENCE).ok()?;
    let mut inner = DerReader::new(body);
    let alg_body = inner.expect_tag(TAG_SEQUENCE).ok()?;
    let mut a = DerReader::new(alg_body);
    let _alg_oid = a.expect_tag(TAG_OID).ok()?;
    let param_oid = a.expect_tag(TAG_OID).ok()?;
    Some(param_oid.to_vec())
}

fn verify_signature_by_oid(
    sig_alg_body: &[u8],
    pub_key_bits: &[u8],
    curve_oid_opt: Option<&[u8]>,
    tbs: &[u8],
    sig: &[u8],
) -> Result<bool, String> {
    let mut r = DerReader::new(sig_alg_body);
    let alg_oid = r.expect_tag(TAG_OID)?;
    let verifier: &dyn signature::VerificationAlgorithm = if alg_oid == OID_ECDSA_WITH_SHA256 {
        match curve_oid_opt {
            Some(o) if o == OID_SECP384R1 => &signature::ECDSA_P384_SHA256_ASN1,
            _ => &signature::ECDSA_P256_SHA256_ASN1,
        }
    } else if alg_oid == OID_ECDSA_WITH_SHA384 {
        match curve_oid_opt {
            Some(o) if o == OID_PRIME256V1 => &signature::ECDSA_P256_SHA384_ASN1,
            _ => &signature::ECDSA_P384_SHA384_ASN1,
        }
    } else if alg_oid == OID_SHA256_WITH_RSA {
        &signature::RSA_PKCS1_2048_8192_SHA256
    } else if alg_oid == OID_SHA384_WITH_RSA {
        &signature::RSA_PKCS1_2048_8192_SHA384
    } else if alg_oid == OID_SHA512_WITH_RSA {
        &signature::RSA_PKCS1_2048_8192_SHA512
    } else if alg_oid == OID_ED25519 {
        &signature::ED25519
    } else {
        return Err("unsupported signature algorithm OID in OCSP verification".to_owned());
    };
    let key = UnparsedPublicKey::new(verifier, pub_key_bits);
    Ok(key.verify(tbs, sig).is_ok())
}

/// Computes percent-encoded Alidns RPC `Signature` (HMAC-SHA1 + Base64).
#[must_use]
pub fn alidns_sign_query(secret: &str, canonical_pairs: &[(&str, &str)]) -> String {
    let mut sorted = canonical_pairs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let canonicalized_query: String = sorted
        .iter()
        .map(|(k, v)| format!("{}={}", alidns_percent_encode(k), alidns_percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", alidns_percent_encode(&canonicalized_query));
    let hmac_secret = format!("{secret}&");
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, hmac_secret.as_bytes());
    let sig = hmac::sign(&key, string_to_sign.as_bytes());
    Base64::encode_string(sig.as_ref())
}

#[must_use]
pub fn alidns_percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for byte in s.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            other => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

/// Computes SHA-256 hex digest of arbitrary bytes (for config domain fingerprinting).
#[must_use]
pub fn sha256_hex(input: &[u8]) -> String {
    let d = digest::digest(&SHA256, input);
    let mut out = String::with_capacity(64);
    for byte in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
#[path = "unit_tests/asn1_time_validation_tests.rs"]
mod asn1_time_validation_tests;
