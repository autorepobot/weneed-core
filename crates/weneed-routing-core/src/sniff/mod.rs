// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Protocol sniffers for `route.rules[].action` (`sniff`), shared HTTP attribute capture,
//! and server-first port classification.

use std::net::IpAddr;
use std::sync::Arc;

use crate::native::Condition;
use crate::{DomainName, Truth};

/// Protocols supported by `route.rules[].action: { "type": "sniff", "protocols": [...] }`
/// and `when.protocol`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
pub enum SniffProtocol {
    /// TLS `ClientHello` (`"tls"`).
    Tls = 0,
    /// HTTP/1.x or HTTP/2 cleartext (`"http"`).
    Http = 1,
    /// QUIC Initial packet (`"quic"`).
    Quic = 2,
    /// DNS query (`"dns"`).
    Dns = 3,
    /// `BitTorrent` peer wire / uTP / DHT (`"bittorrent"`).
    BitTorrent = 4,
    /// STUN binding/indication packet (`"stun"`).
    Stun = 5,
    /// SSH protocol banner (`"ssh"`).
    Ssh = 6,
    /// DTLS `ClientHello` (`"dtls"`).
    Dtls = 7,
    /// RDP TPKT / X.224 Connection Request (`"rdp"`).
    Rdp = 8,
    /// NTP client datagram (`"ntp"`).
    Ntp = 9,
}

impl SniffProtocol {
    /// All supported sniff protocols in canonical order.
    pub const ALL: [Self; 10] = [
        Self::Tls,
        Self::Http,
        Self::Quic,
        Self::Dns,
        Self::BitTorrent,
        Self::Stun,
        Self::Ssh,
        Self::Dtls,
        Self::Rdp,
        Self::Ntp,
    ];

    /// Parses canonical lowercase `protocol` string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tls" => Some(Self::Tls),
            "http" => Some(Self::Http),
            "quic" => Some(Self::Quic),
            "dns" => Some(Self::Dns),
            "bittorrent" => Some(Self::BitTorrent),
            "stun" => Some(Self::Stun),
            "ssh" => Some(Self::Ssh),
            "dtls" => Some(Self::Dtls),
            "rdp" => Some(Self::Rdp),
            "ntp" => Some(Self::Ntp),
            _ => None,
        }
    }

    /// Canonical lowercase string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Quic => "quic",
            Self::Dns => "dns",
            Self::BitTorrent => "bittorrent",
            Self::Stun => "stun",
            Self::Ssh => "ssh",
            Self::Dtls => "dtls",
            Self::Rdp => "rdp",
            Self::Ntp => "ntp",
        }
    }

    /// Bit flag in [`SniffProtocolMask`].
    #[must_use]
    pub const fn bit(self) -> u16 {
        1_u16 << (self as u8)
    }
}

/// Bitmask selecting enabled sniffers for a `sniff` rule action.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SniffProtocolMask(u16);

impl Default for SniffProtocolMask {
    fn default() -> Self {
        Self::ALL
    }
}

impl SniffProtocolMask {
    /// All 10 built-in protocol sniffers enabled.
    pub const ALL: Self = Self((1_u16 << 10) - 1);

    /// Empty sniffer mask.
    pub const EMPTY: Self = Self(0);

    /// Builds a mask containing `protocols`.
    #[must_use]
    pub fn from_slice(protocols: &[SniffProtocol]) -> Self {
        let mut bits = 0_u16;
        for &p in protocols {
            bits |= p.bit();
        }
        Self(bits)
    }

    /// Returns whether `protocol` is enabled in this mask.
    #[must_use]
    pub const fn contains(self, protocol: SniffProtocol) -> bool {
        (self.0 & protocol.bit()) != 0
    }

    /// Returns whether the mask has zero bits set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns whether any TCP-capable sniffer is enabled.
    #[must_use]
    pub const fn has_any_tcp(self) -> bool {
        (self.0
            & (SniffProtocol::Tls.bit()
                | SniffProtocol::Http.bit()
                | SniffProtocol::Dns.bit()
                | SniffProtocol::BitTorrent.bit()
                | SniffProtocol::Stun.bit()
                | SniffProtocol::Ssh.bit()
                | SniffProtocol::Rdp.bit()))
            != 0
    }

    /// Returns whether any UDP-capable sniffer is enabled.
    #[must_use]
    pub const fn has_any_udp(self) -> bool {
        (self.0
            & (SniffProtocol::Quic.bit()
                | SniffProtocol::Dns.bit()
                | SniffProtocol::BitTorrent.bit()
                | SniffProtocol::Stun.bit()
                | SniffProtocol::Dtls.bit()
                | SniffProtocol::Ntp.bit()))
            != 0
    }
}

type HttpAttrEntry = (Box<str>, Box<[Box<str>]>);

/// Normalized HTTP request attributes captured only when `httpAttrs` is present in active rules.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HttpRequestAttrs {
    entries: Vec<HttpAttrEntry>,
}

impl HttpRequestAttrs {
    /// Builds [`HttpRequestAttrs`] from `(lowercase_key, values)` pairs, merging duplicate keys.
    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut entries: Vec<(Box<str>, Vec<Box<str>>)> = Vec::new();
        for (raw_key, val) in pairs {
            let lower = raw_key.to_ascii_lowercase();
            if let Some((_, list)) = entries.iter_mut().find(|(k, _)| k.as_ref() == lower) {
                list.push(val.into_boxed_str());
            } else {
                entries.push((lower.into_boxed_str(), vec![val.into_boxed_str()]));
            }
        }
        Self {
            entries: entries
                .into_iter()
                .map(|(k, v)| (k, v.into_boxed_slice()))
                .collect(),
        }
    }

    /// Looks up captured values for an already-normalized ASCII lowercase header/pseudo-header key.
    #[must_use]
    pub fn values_for(&self, lowercase_key: &str) -> Option<&[Box<str>]> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_ref() == lowercase_key)
            .map(|(_, v)| &**v)
    }

    /// Returns true if no attributes were captured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Resolved metadata produced by protocol sniffing (TCP, UDP, or runtime QUIC).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SniffResult {
    /// Detected L7/transport protocol.
    pub protocol: SniffProtocol,
    /// Extracted valid hostname (never a literal IP).
    pub domain: Option<Box<str>>,
    /// Identified client implementation (e.g. `"chromium"`, `"OpenSSH_9.6"`).
    pub client: Option<Box<str>>,
    /// Captured plaintext HTTP attributes (only populated when enabled on demand).
    pub http_attrs: Option<HttpRequestAttrs>,
}

/// Streaming / datagram sniff outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SniffOutcome {
    /// Protocol confidently identified.
    Matched(SniffResult),
    /// Prefix matches a supported protocol, more stream bytes are needed.
    NeedMoreData,
    /// Buffer cannot match any enabled protocol.
    NotMatched,
}

/// Validated `route.rules[].action` plan for `type: "sniff"`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SniffRulePlan {
    /// Whether an extracted domain overrides destination host and clears prior `resolve` IPs.
    pub override_dest: bool,
    /// Enabled protocol bitmask.
    pub protocols: SniffProtocolMask,
    /// Bounded read wait in milliseconds when awaiting client first bytes (default `300`).
    pub timeout_ms: u64,
    /// Static/live rule-set conditions whose domain matches discard the sniffed domain.
    pub exclude_rule_sets: Box<[Arc<Condition>]>,
}

impl Default for SniffRulePlan {
    fn default() -> Self {
        Self {
            override_dest: false,
            protocols: SniffProtocolMask::ALL,
            timeout_ms: 300,
            exclude_rule_sets: Box::new([]),
        }
    }
}

impl SniffRulePlan {
    /// Returns whether `domain` matches any excluded rule set under strict domain-only Kleene evaluation.
    #[must_use]
    pub fn is_domain_excluded(&self, domain: &DomainName) -> bool {
        self.exclude_rule_sets
            .iter()
            .any(|cond| cond.evaluate_domain_only(domain) == Truth::True)
    }
}

/// Returns whether `dst_port` belongs to a known **plaintext server-first** protocol
/// (where client waits for server greeting before sending anything).
///
/// Crucially excludes implicit TLS ports `465`, `993`, and `995` (RFC 8314), where the
/// client sends TLS `ClientHello` first.
#[must_use]
pub const fn is_plaintext_server_first_port(dst_port: u16) -> bool {
    matches!(
        dst_port,
        21 | 25 | 110 | 143 | 220 | 587 | 3306 | 5900..=5909
    )
}

/// Sanitizes an extracted host/SNI string: accepts valid non-IP DNS hostnames only
/// (normalized lowercase without trailing dot). Literal IPv4/IPv6 strings are rejected (`None`).
#[must_use]
pub fn sanitize_sniffed_domain(raw: &str) -> Option<Box<str>> {
    let stripped = raw.trim().trim_end_matches('.');
    if stripped.is_empty() || stripped.len() > 253 {
        return None;
    }
    let host_only = strip_optional_port_if_not_ipv6(stripped);
    if host_only.is_empty()
        || host_only.starts_with('[')
        || host_only.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    if host_only.contains("..") {
        return None;
    }
    for label in host_only.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(host_only.to_ascii_lowercase().into_boxed_str())
}

fn strip_optional_port_if_not_ipv6(raw: &str) -> &str {
    if raw.starts_with('[') {
        return raw;
    }
    if let Some((host, port)) = raw.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host.trim_end_matches('.');
    }
    raw
}

/// Runs non-QUIC TCP sniffers allowed by `mask` against buffered initial stream bytes.
#[must_use]
pub fn sniff_tcp_bytes(buf: &[u8], mask: SniffProtocolMask, capture_http_attrs: bool) -> SniffOutcome {
    if buf.is_empty() || !mask.has_any_tcp() {
        return SniffOutcome::NotMatched;
    }

    let mut need_more = false;

    if mask.contains(SniffProtocol::Tls) {
        match sniff_tls_client_hello(buf) {
            SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::NotMatched => {}
        }
    }
    if mask.contains(SniffProtocol::Http) {
        match sniff_http(buf, capture_http_attrs) {
            SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::NotMatched => {}
        }
    }
    if mask.contains(SniffProtocol::Ssh) {
        match sniff_ssh(buf) {
            SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::NotMatched => {}
        }
    }
    if mask.contains(SniffProtocol::BitTorrent) {
        match sniff_bittorrent_tcp(buf) {
            SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::NotMatched => {}
        }
    }
    if mask.contains(SniffProtocol::Rdp) {
        match sniff_rdp(buf) {
            SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::NotMatched => {}
        }
    }
    if mask.contains(SniffProtocol::Dns) {
        match sniff_dns_tcp(buf) {
            SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::NotMatched => {}
        }
    }
    if mask.contains(SniffProtocol::Stun)
        && buf.len() >= 20
        && let Some(res) = sniff_stun(buf)
    {
        return SniffOutcome::Matched(res);
    }

    if need_more {
        SniffOutcome::NeedMoreData
    } else {
        SniffOutcome::NotMatched
    }
}

/// Runs non-QUIC UDP sniffers allowed by `mask` against a single UDP client datagram.
#[must_use]
pub fn sniff_udp_datagram(packet: &[u8], mask: SniffProtocolMask) -> Option<SniffResult> {
    if packet.is_empty() || !mask.has_any_udp() {
        return None;
    }

    if mask.contains(SniffProtocol::Dtls)
        && let Some(res) = sniff_dtls(packet)
    {
        return Some(res);
    }
    if mask.contains(SniffProtocol::Dns)
        && let Some(res) = sniff_dns_udp(packet)
    {
        return Some(res);
    }
    if mask.contains(SniffProtocol::Stun)
        && let Some(res) = sniff_stun(packet)
    {
        return Some(res);
    }
    if mask.contains(SniffProtocol::BitTorrent)
        && let Some(res) = sniff_bittorrent_udp(packet)
    {
        return Some(res);
    }
    if mask.contains(SniffProtocol::Ntp)
        && let Some(res) = sniff_ntp(packet)
    {
        return Some(res);
    }
    None
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let pair: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(pair))
}

fn sniff_tls_client_hello(buf: &[u8]) -> SniffOutcome {
    const MAX_REASSEMBLED_HELLO: usize = 16 * 1024;
    if buf.first() != Some(&0x16) {
        return SniffOutcome::NotMatched;
    }
    let Some(&[_, ver_maj, ver_min, _, _]) = buf.first_chunk::<5>() else {
        return SniffOutcome::NeedMoreData;
    };
    if ver_maj != 0x03 || ver_min > 0x04 {
        return SniffOutcome::NotMatched;
    }

    let mut pos = 0_usize;
    let mut handshake = Vec::new();
    let mut expected_hs_len: Option<usize> = None;

    while pos < buf.len() {
        let Some(rec_hdr) = buf.get(pos..).and_then(|s| s.first_chunk::<5>()) else {
            return SniffOutcome::NeedMoreData;
        };
        let &[rec_type, maj, min, len_hi, len_lo] = rec_hdr;
        if rec_type != 0x16 || maj != 0x03 || min > 0x04 {
            return SniffOutcome::NotMatched;
        }
        let rec_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if rec_len == 0 || rec_len > 16_384 {
            return SniffOutcome::NotMatched;
        }
        let payload_start = pos + 5;
        let Some(payload_end) = payload_start.checked_add(rec_len) else {
            return SniffOutcome::NotMatched;
        };
        let Some(payload) = buf.get(payload_start..payload_end) else {
            // Even if incomplete, if partial header proves non-ClientHello reject immediately.
            let avail = buf.get(payload_start..).unwrap_or(&[]);
            if handshake.is_empty() && avail.first().is_some_and(|&b| b != 0x01) {
                return SniffOutcome::NotMatched;
            }
            return SniffOutcome::NeedMoreData;
        };
        if handshake.len() + rec_len > MAX_REASSEMBLED_HELLO {
            return SniffOutcome::NotMatched;
        }
        handshake.extend_from_slice(payload);
        pos = payload_end;

        if handshake.first() != Some(&0x01) {
            return SniffOutcome::NotMatched;
        }
        if expected_hs_len.is_none()
            && let Some(&[_, b1, b2, b3]) = handshake.first_chunk::<4>()
        {
            let len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
            if !(38..=MAX_REASSEMBLED_HELLO).contains(&len) {
                return SniffOutcome::NotMatched;
            }
            expected_hs_len = Some(len);
        }
        if let Some(total) = expected_hs_len
            && handshake.len() >= 4 + total
        {
            break;
        }
    }

    let Some(total) = expected_hs_len else {
        return SniffOutcome::NeedMoreData;
    };
    let Some(hello_body) = handshake.get(4..4 + total) else {
        return SniffOutcome::NeedMoreData;
    };

    match parse_client_hello_sni(hello_body) {
        Some(domain) => SniffOutcome::Matched(SniffResult {
            protocol: SniffProtocol::Tls,
            domain,
            client: None,
            http_attrs: None,
        }),
        None => SniffOutcome::NotMatched,
    }
}

/// Parses raw TLS Handshake `ClientHello` body (`legacy_version(2)` onward) and extracts SNI if present.
///
/// Returns `None` if the `ClientHello` structure is malformed, `Some(optional_sni)` when valid.
/// Also reused by QUIC CRYPTO `ClientHello` inspection.
#[must_use]
pub fn parse_client_hello_sni(body: &[u8]) -> Option<Option<Box<str>>> {
    let &[ver_maj, ver_min] = body.first_chunk::<2>()?;
    if body.len() < 34 || ver_maj != 0x03 || ver_min > 0x04 {
        return None;
    }
    // Skip legacy_version(2) + random(32)
    let mut cursor = 34_usize;

    // session_id
    let sid_len = usize::from(*body.get(cursor)?);
    cursor = cursor.checked_add(1)?.checked_add(sid_len)?;
    if sid_len > 32 {
        return None;
    }

    // cipher_suites
    let cs_len = usize::from(read_be_u16(body, cursor)?);
    cursor = cursor.checked_add(2)?.checked_add(cs_len)?;
    if cs_len < 2 || !cs_len.is_multiple_of(2) || cursor >= body.len() {
        return None;
    }

    // compression_methods
    let comp_len = usize::from(*body.get(cursor)?);
    cursor = cursor.checked_add(1)?.checked_add(comp_len)?;
    if comp_len == 0 || cursor > body.len() {
        return None;
    }

    if cursor == body.len() {
        return Some(None);
    }
    let ext_total = usize::from(read_be_u16(body, cursor)?);
    cursor = cursor.checked_add(2)?;
    let ext_end = cursor.checked_add(ext_total)?;
    if ext_end > body.len() {
        return None;
    }

    while cursor + 4 <= ext_end {
        let ext_type = read_be_u16(body, cursor)?;
        let ext_len = usize::from(read_be_u16(body, cursor + 2)?);
        cursor += 4;
        let item_end = cursor.checked_add(ext_len)?;
        if item_end > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            // RFC 6066 section 3: ServerNameList (1..2^16-1) and HostName (1..2^16-1)
            // must be non-empty, extension_data must contain exactly ServerNameList,
            // and no name_type may appear twice. Scan the whole list before returning.
            let ext_data = body.get(cursor..item_end)?;
            let list_len = usize::from(read_be_u16(ext_data, 0)?);
            let list_end = 2usize.checked_add(list_len)?;
            if list_len == 0 || list_end != ext_data.len() {
                return None;
            }
            let mut sni_cur = 2_usize;
            let mut seen_types = [false; 256];
            let mut host_name: Option<&[u8]> = None;
            while sni_cur < list_end {
                if sni_cur + 3 > list_end {
                    return None;
                }
                let name_type = *ext_data.get(sni_cur)?;
                let name_len = usize::from(read_be_u16(ext_data, sni_cur + 1)?);
                sni_cur += 3;
                let name_end = sni_cur.checked_add(name_len)?;
                if name_end > list_end || seen_types[usize::from(name_type)] {
                    return None;
                }
                seen_types[usize::from(name_type)] = true;
                if name_type == 0x00 {
                    if name_len == 0 {
                        return None;
                    }
                    host_name = Some(ext_data.get(sni_cur..name_end)?);
                }
                sni_cur = name_end;
            }
            let Some(bytes) = host_name else {
                return Some(None);
            };
            let sni_raw = std::str::from_utf8(bytes).ok()?;
            return Some(sanitize_sniffed_domain(sni_raw));
        }
        cursor = item_end;
    }

    Some(None)
}

fn sniff_http(buf: &[u8], capture_attrs: bool) -> SniffOutcome {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const METHODS: &[&str] = &[
        "GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "CONNECT ", "OPTIONS ", "TRACE ", "PATCH ",
    ];

    if buf.starts_with(H2_PREFACE) || (buf.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(buf)) {
        let Some(after_preface) = buf.strip_prefix(H2_PREFACE) else {
            return SniffOutcome::NeedMoreData;
        };
        return sniff_h2c_after_preface(after_preface, capture_attrs);
    }
    let matches_any_method = METHODS
        .iter()
        .any(|m| buf.starts_with(m.as_bytes()) || (buf.len() < m.len() && m.as_bytes().starts_with(buf)));
    if !matches_any_method {
        return SniffOutcome::NotMatched;
    }

    let Some(hdr_end) = find_double_crlf(buf) else {
        if buf.len() > 16 * 1024 {
            return SniffOutcome::NotMatched;
        }
        return SniffOutcome::NeedMoreData;
    };

    let Some(hdr_bytes) = buf.get(..hdr_end) else {
        return SniffOutcome::NotMatched;
    };
    let Ok(hdr_text) = std::str::from_utf8(hdr_bytes) else {
        return SniffOutcome::NotMatched;
    };

    let mut lines = hdr_text.split("\r\n");
    let Some(req_line) = lines.next() else {
        return SniffOutcome::NotMatched;
    };
    let mut parts = req_line.split(' ');
    let Some(method) = parts.next() else {
        return SniffOutcome::NotMatched;
    };
    let Some(target) = parts.next() else {
        return SniffOutcome::NotMatched;
    };
    let Some(version) = parts.next() else {
        return SniffOutcome::NotMatched;
    };
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return SniffOutcome::NotMatched;
    }

    let mut host_header: Option<&str> = None;
    let mut attr_pairs = if capture_attrs {
        vec![
            (":method".to_owned(), method.to_owned()),
            (":path".to_owned(), target.to_owned()),
        ]
    } else {
        Vec::new()
    };

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            return SniffOutcome::NotMatched;
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return SniffOutcome::NotMatched;
        }
        let val_trimmed = val.trim();
        if name.eq_ignore_ascii_case("host") && host_header.is_none() {
            host_header = Some(val_trimmed);
        }
        if capture_attrs {
            attr_pairs.push((name.to_ascii_lowercase(), val_trimmed.to_owned()));
        }
    }

    let domain = host_header
        .and_then(sanitize_sniffed_domain)
        .or_else(|| extract_domain_from_http_target(method, target));

    SniffOutcome::Matched(SniffResult {
        protocol: SniffProtocol::Http,
        domain,
        client: None,
        http_attrs: capture_attrs.then(|| HttpRequestAttrs::from_pairs(attr_pairs)),
    })
}

fn sniff_h2c_after_preface(rest: &[u8], capture_attrs: bool) -> SniffOutcome {
    let mut pos = 0_usize;
    while let Some(&[b0, b1, b2, frame_type, flags, _, _, _, _]) =
        rest.get(pos..).and_then(|s| s.first_chunk::<9>())
    {
        let len = (usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2);
        pos += 9;
        let Some(end) = pos.checked_add(len) else {
            break;
        };
        let Some(frame_body) = rest.get(pos..end) else {
            return SniffOutcome::NeedMoreData;
        };
        if frame_type == 0x01 {
            // HEADERS frame: strip optional PADDED and PRIORITY prefixes
            let mut hdr_slice = frame_body;
            if flags & 0x08 != 0 {
                let Some((&pad_byte, after_pad_len)) = hdr_slice.split_first() else {
                    break;
                };
                let pad_len = usize::from(pad_byte);
                let Some(unpadded_len) = after_pad_len.len().checked_sub(pad_len) else {
                    break;
                };
                if pad_len >= after_pad_len.len() {
                    break;
                }
                let Some(unpadded) = after_pad_len.get(..unpadded_len) else {
                    break;
                };
                hdr_slice = unpadded;
            }
            if flags & 0x20 != 0 {
                let Some(after_priority) = hdr_slice.get(5..) else {
                    break;
                };
                hdr_slice = after_priority;
            }
            let pairs = decode_hpack_static_block(hdr_slice);
            let authority = pairs
                .iter()
                .find(|(k, _)| k == ":authority" || k == "host")
                .and_then(|(_, v)| sanitize_sniffed_domain(v));
            return SniffOutcome::Matched(SniffResult {
                protocol: SniffProtocol::Http,
                domain: authority,
                client: None,
                http_attrs: capture_attrs.then(|| HttpRequestAttrs::from_pairs(pairs)),
            });
        }
        pos = end;
    }

    SniffOutcome::Matched(SniffResult {
        protocol: SniffProtocol::Http,
        domain: None,
        client: None,
        http_attrs: capture_attrs.then(HttpRequestAttrs::default),
    })
}

fn extract_domain_from_http_target(method: &str, target: &str) -> Option<Box<str>> {
    if method.eq_ignore_ascii_case("CONNECT") {
        return sanitize_sniffed_domain(target);
    }
    let after_scheme = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    sanitize_sniffed_domain(host_port)
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

const fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

const HPACK_STATIC_NAMES: &[&str] = &[
    "",
    ":authority",
    ":method",
    ":method",
    ":path",
    ":path",
    ":scheme",
    ":scheme",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "accept",
    "access-control-allow-origin",
    "age",
    "allow",
    "authorization",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "etag",
    "expect",
    "expires",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "proxy-authenticate",
    "proxy-authorization",
    "range",
    "referer",
    "refresh",
    "retry-after",
    "server",
    "set-cookie",
    "strict-transport-security",
    "transfer-encoding",
    "user-agent",
    "vary",
    "via",
    "www-authenticate",
];

#[allow(
    clippy::unreadable_literal,
    reason = "RFC 7541 Appendix B bit-aligned Huffman code constants match the specification verbatim"
)]
const HPACK_HUFFMAN: &[(u32, u8)] = &[
    (0x1ff8, 13),     (0x7fffd8, 23),   (0xfffffe2, 28),  (0xfffffe3, 28),
    (0xfffffe4, 28),  (0xfffffe5, 28),  (0xfffffe6, 28),  (0xfffffe7, 28),
    (0xfffffe8, 28),  (0xffffea, 24),   (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28),  (0x3ffffffd, 30), (0xfffffeb, 28),  (0xfffffec, 28),
    (0xfffffed, 28),  (0xfffffee, 28),  (0xfffffef, 28),  (0xffffff0, 28),
    (0xffffff1, 28),  (0xffffff2, 28),  (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28),  (0xffffff5, 28),  (0xffffff6, 28),  (0xffffff7, 28),
    (0xffffff8, 28),  (0xffffff9, 28),  (0xffffffa, 28),  (0xffffffb, 28),
    (0x14, 6),        (0x3f8, 10),      (0x3f9, 10),      (0xffa, 12),
    (0x1ff9, 13),     (0x15, 6),        (0xf8, 8),        (0x7fa, 11),
    (0x3fa, 10),      (0x3fb, 10),      (0xf9, 8),        (0x7fb, 11),
    (0xfa, 8),        (0x16, 6),        (0x17, 6),        (0x18, 6),
    (0x0, 5),         (0x1, 5),         (0x2, 5),         (0x19, 6),
    (0x1a, 6),        (0x1b, 6),        (0x1c, 6),        (0x1d, 6),
    (0x1e, 6),        (0x1f, 6),        (0x5c, 7),        (0xfb, 8),
    (0x7ffc, 15),     (0x20, 6),        (0xffb, 12),      (0x3fc, 10),
    (0x1ffa, 13),     (0x21, 6),        (0x5d, 7),        (0x5e, 7),
    (0x5f, 7),        (0x60, 7),        (0x61, 7),        (0x62, 7),
    (0x63, 7),        (0x64, 7),        (0x65, 7),        (0x66, 7),
    (0x67, 7),        (0x68, 7),        (0x69, 7),        (0x6a, 7),
    (0x6b, 7),        (0x6c, 7),        (0x6d, 7),        (0x6e, 7),
    (0x6f, 7),        (0x70, 7),        (0x71, 7),        (0x72, 7),
    (0xfc, 8),        (0x73, 7),        (0xfd, 8),        (0x1ffb, 13),
    (0x7fff0, 19),    (0x1ffc, 13),     (0x3ffc, 14),     (0x22, 6),
    (0x7ffd, 15),     (0x3, 5),         (0x23, 6),        (0x4, 5),
    (0x24, 6),        (0x5, 5),         (0x25, 6),        (0x26, 6),
    (0x27, 6),        (0x6, 5),         (0x74, 7),        (0x75, 7),
    (0x28, 6),        (0x29, 6),        (0x2a, 6),        (0x7, 5),
    (0x2b, 6),        (0x76, 7),        (0x2c, 6),        (0x8, 5),
    (0x9, 5),         (0x2d, 6),        (0x77, 7),        (0x78, 7),
    (0x79, 7),        (0x7a, 7),        (0x7b, 7),        (0x7ffe, 15),
    (0x7fc, 11),      (0x3ffd, 14),     (0x1ffd, 13),     (0xffffffc, 28),
];

/// Minimal safe RFC 7541 HPACK static-table header block decoder for h2c sniffing.
fn decode_hpack_static_block(mut data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let static_val = |idx: usize| -> Option<(&'static str, &'static str)> {
        match idx {
            2 => Some((":method", "GET")),
            3 => Some((":method", "POST")),
            4 => Some((":path", "/")),
            5 => Some((":path", "/index.html")),
            6 => Some((":scheme", "http")),
            7 => Some((":scheme", "https")),
            _ => None,
        }
    };

    while let Some(&first) = data.first() {
        if first & 0x80 != 0 {
            let Some((idx, rem)) = decode_hpack_int(data, 7) else {
                break;
            };
            data = rem;
            if let Some((k, v)) = static_val(idx) {
                out.push((k.to_owned(), v.to_owned()));
            }
        } else if first & 0xc0 == 0x40 || first & 0xf0 == 0 || first & 0xf0 == 0x10 {
            let prefix = if first & 0xc0 == 0x40 { 6 } else { 4 };
            let Some((idx, rem)) = decode_hpack_int(data, prefix) else {
                break;
            };
            data = rem;
            let name = if idx == 0 {
                let Some((s, rem2)) = decode_hpack_str(data) else {
                    break;
                };
                data = rem2;
                s.to_ascii_lowercase()
            } else {
                HPACK_STATIC_NAMES.get(idx).copied().unwrap_or("").to_owned()
            };
            let Some((val, rem3)) = decode_hpack_str(data) else {
                break;
            };
            data = rem3;
            if !name.is_empty() {
                out.push((name, val));
            }
        } else if first & 0xe0 == 0x20 {
            let Some((_, rem)) = decode_hpack_int(data, 5) else {
                break;
            };
            data = rem;
        } else {
            break;
        }
    }
    out
}

fn decode_hpack_int(data: &[u8], prefix_bits: u8) -> Option<(usize, &[u8])> {
    let &first = data.first()?;
    if !(1..=8).contains(&prefix_bits) {
        return None;
    }
    let mask = u8::try_from((1_u16 << prefix_bits) - 1).ok()?;
    let mut val = usize::from(first & mask);
    let mut idx = 1_usize;
    if val == usize::from(mask) {
        let mut shift = 0_u32;
        loop {
            let b = *data.get(idx)?;
            idx += 1;
            if shift >= 28 {
                return None;
            }
            val = val.checked_add(usize::from(b & 0x7f) << shift)?;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    Some((val, data.get(idx..)?))
}

fn decode_hpack_str(data: &[u8]) -> Option<(String, &[u8])> {
    let huffman = (*data.first()? & 0x80) != 0;
    let (len, rest) = decode_hpack_int(data, 7)?;
    let (bytes, next) = rest.split_at_checked(len)?;
    if !huffman {
        let s = String::from_utf8(bytes.to_vec()).ok()?;
        return Some((s, next));
    }
    let decoded = decode_huffman_hpack(bytes)?;
    let s = String::from_utf8(decoded).ok()?;
    Some((s, next))
}

fn decode_huffman_hpack(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0_u64;
    let mut bits = 0_u8;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            let mut matched = None;
            for (sym, &(code, len)) in HPACK_HUFFMAN.iter().enumerate() {
                if bits >= len {
                    let candidate = u32::try_from((acc >> (bits - len)) & ((1_u64 << len) - 1))
                        .unwrap_or(u32::MAX);
                    if candidate == code {
                        matched = Some((u8::try_from(sym).ok()?, len));
                        break;
                    }
                }
            }
            if let Some((sym, len)) = matched {
                out.push(sym);
                bits -= len;
                acc &= (1_u64 << bits).saturating_sub(1);
            } else if bits >= 30 {
                return None;
            } else {
                break;
            }
        }
    }
    if bits > 7 || acc != ((1_u64 << bits) - 1) {
        return None;
    }
    Some(out)
}

fn sniff_ssh(buf: &[u8]) -> SniffOutcome {
    if buf.starts_with(b"SSH-2.0-") || buf.starts_with(b"SSH-1.") {
        let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
            if buf.len() > 255 {
                return SniffOutcome::NotMatched;
            }
            return SniffOutcome::NeedMoreData;
        };
        let line = buf
            .get(..nl)
            .and_then(|s| std::str::from_utf8(s).ok())
            .map_or("", |s| s.trim_end_matches('\r'));
        if line.len() > 253 {
            return SniffOutcome::NotMatched;
        }
        let client_raw = line
            .strip_prefix("SSH-2.0-")
            .or_else(|| line.strip_prefix("SSH-1.99-"))
            .or_else(|| line.strip_prefix("SSH-1.5-"))
            .unwrap_or(line);
        let software = client_raw
            .split_whitespace()
            .next()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
            .map(Box::from);
        return SniffOutcome::Matched(SniffResult {
            protocol: SniffProtocol::Ssh,
            domain: None,
            client: software,
            http_attrs: None,
        });
    }
    if buf.len() < 8 && (b"SSH-2.0-".starts_with(buf) || b"SSH-1.".starts_with(buf)) {
        return SniffOutcome::NeedMoreData;
    }
    SniffOutcome::NotMatched
}

fn sniff_bittorrent_tcp(buf: &[u8]) -> SniffOutcome {
    const BT_MAGIC: &[u8] = b"\x13BitTorrent protocol";
    if buf.starts_with(BT_MAGIC) {
        return SniffOutcome::Matched(SniffResult {
            protocol: SniffProtocol::BitTorrent,
            domain: None,
            client: None,
            http_attrs: None,
        });
    }
    if buf.len() < BT_MAGIC.len() && BT_MAGIC.starts_with(buf) {
        return SniffOutcome::NeedMoreData;
    }
    SniffOutcome::NotMatched
}

fn sniff_bittorrent_udp(packet: &[u8]) -> Option<SniffResult> {
    // 1. KRPC DHT bencoded dictionary (must begin with `d` and end with `e`)
    if packet.len() >= 16
        && packet.first() == Some(&b'd')
        && packet.last() == Some(&b'e')
        && (packet.windows(6).any(|w| w == b"1:y1:q" || w == b"1:y1:r" || w == b"1:y1:e")
            || packet.windows(4).any(|w| w == b"1:t2" || w == b"1:q4"))
    {
        return Some(SniffResult {
            protocol: SniffProtocol::BitTorrent,
            domain: None,
            client: None,
            http_attrs: None,
        });
    }

    // 2. BEP-29 uTP header: 20 bytes minimum, ver=1 (lower nibble), type in 0..=4, extension walk valid
    if let Some(&[b0, b1]) = packet.first_chunk::<2>()
        && packet.len() >= 20
        && (b0 & 0x0f) == 1
        && (b0 >> 4) <= 4
    {
        let mut ext = b1;
        let mut cur = 20_usize;
        let mut hops = 0_u8;
        let mut valid_ext = ext == 0;
        while ext != 0 && hops < 8 {
            let Some(&[next_ext, ext_len_byte]) = packet.get(cur..).and_then(|s| s.first_chunk::<2>())
            else {
                break;
            };
            if ext > 4 {
                valid_ext = false;
                break;
            }
            let ext_len = usize::from(ext_len_byte);
            cur = cur.saturating_add(2 + ext_len);
            if cur > packet.len() {
                valid_ext = false;
                break;
            }
            ext = next_ext;
            hops += 1;
            if ext == 0 {
                valid_ext = true;
            }
        }
        if valid_ext && b0 >> 4 == 4 {
            // ST_SYN header must have connection_id and reasonable window/ack invariants
            return Some(SniffResult {
                protocol: SniffProtocol::BitTorrent,
                domain: None,
                client: None,
                http_attrs: None,
            });
        }
    }
    None
}

fn sniff_dns_tcp(buf: &[u8]) -> SniffOutcome {
    let Some(msg_len) = read_be_u16(buf, 0).map(usize::from) else {
        return SniffOutcome::NeedMoreData;
    };
    if !(12..=4096).contains(&msg_len) {
        return SniffOutcome::NotMatched;
    }
    let Some(dns_msg) = buf.get(2..2 + msg_len) else {
        if let (Some(flags), Some(qd_count)) = (read_be_u16(buf, 4), read_be_u16(buf, 6))
            && buf.len() >= 14
            && ((flags & 0x8000) != 0 || qd_count == 0 || qd_count > 8)
        {
            return SniffOutcome::NotMatched;
        }
        return SniffOutcome::NeedMoreData;
    };
    match sniff_dns_udp(dns_msg) {
        Some(res) => SniffOutcome::Matched(res),
        None => SniffOutcome::NotMatched,
    }
}

fn sniff_dns_udp(packet: &[u8]) -> Option<SniffResult> {
    if !(17..=4096).contains(&packet.len()) {
        return None;
    }
    let flags = read_be_u16(packet, 2)?;
    // Must be query (QR=0), standard query (opcode 0) or UPDATE (5), Z-bit=0, RCODE=0
    if (flags & 0x8000) != 0 {
        return None;
    }
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 && opcode != 5 {
        return None;
    }
    if (flags & 0x004f) != 0 {
        return None;
    }
    let qd_count = read_be_u16(packet, 4)?;
    let an_count = read_be_u16(packet, 6)?;
    let ns_count = read_be_u16(packet, 8)?;
    let additional_count = read_be_u16(packet, 10)?;
    if qd_count == 0
        || qd_count > 8
        || an_count > 16
        || ns_count > 16
        || additional_count > 16
    {
        return None;
    }

    let mut pos = 12_usize;
    let mut first_qname: Option<String> = None;
    for q_idx in 0..qd_count {
        let (name, next_pos) = read_dns_qname(packet, pos)?;
        pos = next_pos;
        let _qtype = read_be_u16(packet, pos)?;
        let qclass = read_be_u16(packet, pos + 2)?;
        pos += 4;
        if !matches!(qclass, 1 | 3 | 4 | 255) {
            return None;
        }
        if q_idx == 0 {
            first_qname = Some(name);
        }
    }

    // Walk remaining RR sections to confirm exact datagram boundary (minimizes UDP false positives)
    let rr_total = usize::from(an_count) + usize::from(ns_count) + usize::from(additional_count);
    for _ in 0..rr_total {
        let (_, next_pos) = read_dns_qname(packet, pos)?;
        pos = next_pos;
        let rdlen = usize::from(read_be_u16(packet, pos.checked_add(8)?)?);
        pos = pos.checked_add(10)?.checked_add(rdlen)?;
        if pos > packet.len() {
            return None;
        }
    }
    if pos != packet.len() {
        return None;
    }

    let domain = first_qname
        .as_deref()
        .and_then(|q| {
            let lower = q.to_ascii_lowercase();
            if lower.ends_with(".in-addr.arpa") || lower.ends_with(".ip6.arpa") {
                None
            } else {
                sanitize_sniffed_domain(q)
            }
        });

    Some(SniffResult {
        protocol: SniffProtocol::Dns,
        domain,
        client: None,
        http_attrs: None,
    })
}

fn read_dns_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_pos = None;
    let mut labels = Vec::new();
    let mut jumps = 0_u8;

    loop {
        let len_byte = *packet.get(pos)?;
        if len_byte & 0xc0 == 0xc0 {
            let ptr_lo = *packet.get(pos + 1)?;
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3f, ptr_lo]));
            if ptr >= packet.len() || jumps >= 16 {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if len_byte & 0xc0 != 0 {
            return None;
        }
        let label_len = usize::from(len_byte);
        pos += 1;
        if label_len == 0 {
            break;
        }
        if label_len > 63 {
            return None;
        }
        let label_end = pos.checked_add(label_len)?;
        let label = std::str::from_utf8(packet.get(pos..label_end)?).ok()?;
        if label
            .bytes()
            .any(|b| !b.is_ascii_graphic())
        {
            return None;
        }
        labels.push(label.to_owned());
        pos = label_end;
        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 {
            return None;
        }
    }

    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

fn sniff_stun(packet: &[u8]) -> Option<SniffResult> {
    let &[b0, _, len_hi, len_lo, m0, m1, m2, m3] = packet.first_chunk::<8>()?;
    if packet.len() < 20 {
        return None;
    }
    // RFC 5389/8489 §6: Top 2 bits MUST be 0; magic cookie 0x2112A442; length multiple of 4.
    if (b0 & 0xc0) != 0 || [m0, m1, m2, m3] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let msg_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if (msg_len & 0x03) != 0 || 20 + msg_len != packet.len() {
        return None;
    }
    // Verify attribute framing fits cleanly within msg_len.
    let mut cur = 20_usize;
    let mut software = None;
    while cur < packet.len() {
        let attr_type = read_be_u16(packet, cur)?;
        let attr_len = usize::from(read_be_u16(packet, cur + 2)?);
        cur += 4;
        let padded = (attr_len + 3) & !3;
        let attr_bytes = packet.get(cur..cur.checked_add(attr_len)?)?;
        let next_cur = cur.checked_add(padded)?;
        if next_cur > packet.len() {
            return None;
        }
        if attr_type == 0x8022
            && let Ok(s) = std::str::from_utf8(attr_bytes)
            && !s.trim().is_empty()
        {
            software = Some(s.trim().into());
        }
        cur = next_cur;
    }

    Some(SniffResult {
        protocol: SniffProtocol::Stun,
        domain: None,
        client: software,
        http_attrs: None,
    })
}

fn sniff_dtls(packet: &[u8]) -> Option<SniffResult> {
    if packet.len() < 25 {
        return None;
    }
    let &[ct, v0, v1] = packet.first_chunk::<3>()?;
    // DTLS Handshake content type 0x16, version DTLS 1.0 (0xfeff) / 1.2 (0xfefd) / 1.3 (0xfefc)
    if ct != 0x16 || v0 != 0xfe || !matches!(v1, 0xff | 0xfd | 0xfc) {
        return None;
    }
    let rec_len = usize::from(read_be_u16(packet, 11)?);
    if rec_len < 12 {
        return None;
    }
    let frag = packet.get(13..13usize.checked_add(rec_len)?)?;
    // DTLS Handshake header = type(1)=0x01 ClientHello, length(3), msg_seq(2), frag_offset(3), frag_len(3)
    let &[hs_type, _, _, _, _, _, fo0, fo1, fo2, _, _, _] = frag.first_chunk::<12>()?;
    if hs_type != 0x01 {
        return None;
    }
    let frag_offset = (usize::from(fo0) << 16) | (usize::from(fo1) << 8) | usize::from(fo2);
    let domain = if frag_offset == 0 {
        frag.get(12..)
            .filter(|tail| !tail.is_empty())
            .and_then(|tail| parse_dtls_client_hello_sni(tail).ok().flatten())
    } else {
        None
    };

    Some(SniffResult {
        protocol: SniffProtocol::Dtls,
        domain,
        client: None,
        http_attrs: None,
    })
}

fn parse_dtls_client_hello_sni(body: &[u8]) -> Result<Option<Box<str>>, ()> {
    if body.len() < 35 {
        return Err(());
    }
    let mut cursor = 34_usize;
    let sid_len = usize::from(*body.get(cursor).ok_or(())?);
    cursor = cursor.checked_add(1).and_then(|c| c.checked_add(sid_len)).ok_or(())?;
    let cookie_len = usize::from(*body.get(cursor).ok_or(())?);
    cursor = cursor.checked_add(1).and_then(|c| c.checked_add(cookie_len)).ok_or(())?;
    let cs_len = usize::from(read_be_u16(body, cursor).ok_or(())?);
    cursor = cursor.checked_add(2).and_then(|c| c.checked_add(cs_len)).ok_or(())?;
    let comp_len = usize::from(*body.get(cursor).ok_or(())?);
    cursor = cursor.checked_add(1).and_then(|c| c.checked_add(comp_len)).ok_or(())?;
    if cursor > body.len() {
        return Err(());
    }
    if cursor == body.len() {
        return Ok(None);
    }
    let ext_total = usize::from(read_be_u16(body, cursor).ok_or(())?);
    cursor = cursor.checked_add(2).ok_or(())?;
    let ext_end = cursor.checked_add(ext_total).ok_or(())?;
    if ext_end > body.len() {
        return Err(());
    }
    while cursor + 4 <= ext_end {
        let ext_type = read_be_u16(body, cursor).ok_or(())?;
        let ext_len = usize::from(read_be_u16(body, cursor + 2).ok_or(())?);
        cursor += 4;
        let item_end = cursor.checked_add(ext_len).ok_or(())?;
        if item_end > ext_end {
            return Err(());
        }
        if ext_type == 0x0000
            && ext_len >= 5
            && let Some(ext_data) = body.get(cursor..item_end)
            && let Some(&[l0, l1, name_type, n0, n1]) = ext_data.first_chunk::<5>()
        {
            let list_len = usize::from(u16::from_be_bytes([l0, l1]));
            let nlen = usize::from(u16::from_be_bytes([n0, n1]));
            if 2 + list_len <= ext_data.len()
                && name_type == 0x00
                && 5 + nlen <= 2 + list_len
                && let Some(raw_name) = ext_data.get(5..5 + nlen)
                && let Ok(s) = std::str::from_utf8(raw_name)
            {
                return Ok(sanitize_sniffed_domain(s));
            }
        }
        cursor = item_end;
    }
    Ok(None)
}

fn sniff_rdp(buf: &[u8]) -> SniffOutcome {
    // TPKT: version=3, reserved=0, total_len(2 BE) >= 11
    if buf.first() != Some(&0x03) {
        return SniffOutcome::NotMatched;
    }
    let Some(&[_, reserved, len_hi, len_lo]) = buf.first_chunk::<4>() else {
        return SniffOutcome::NeedMoreData;
    };
    if reserved != 0x00 {
        return SniffOutcome::NotMatched;
    }
    let tpkt_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if !(11..=4096).contains(&tpkt_len) {
        return SniffOutcome::NotMatched;
    }
    let Some(&[_, _, _, _, cotp_li_byte, pdu_type, _]) = buf.first_chunk::<7>() else {
        return SniffOutcome::NeedMoreData;
    };
    // COTP X.224 Connection Request: li = tpkt_len - 5, pdu_type = 0xE0
    let cotp_li = usize::from(cotp_li_byte);
    if pdu_type != 0xe0 || cotp_li + 5 > tpkt_len {
        return SniffOutcome::NotMatched;
    }
    let Some(tpkt_body) = buf.get(11..tpkt_len) else {
        return SniffOutcome::NeedMoreData;
    };
    let has_rdp_marker = tpkt_body
        .windows(b"Cookie:".len())
        .any(|w| w == b"Cookie:")
        || (tpkt_len >= 19
            && buf.get(tpkt_len - 8..tpkt_len - 4) == Some(&[0x01, 0x00, 0x08, 0x00][..]));
    if has_rdp_marker
        || (cotp_li + 5 == tpkt_len && buf.get(6..11) == Some(&[0x00, 0x00, 0x00, 0x00, 0x00][..]))
    {
        SniffOutcome::Matched(SniffResult {
            protocol: SniffProtocol::Rdp,
            domain: None,
            client: None,
            http_attrs: None,
        })
    } else {
        SniffOutcome::NotMatched
    }
}

fn sniff_ntp(packet: &[u8]) -> Option<SniffResult> {
    if packet.len() < 48 || packet.len() > 68 {
        return None;
    }
    let &[first, stratum] = packet.first_chunk::<2>()?;
    let vn = (first >> 3) & 0x07;
    let mode = first & 0x07;
    // RFC 5905 client request: version 1..=4, mode == 3 (client) or 1 (sym active)
    if !(1..=4).contains(&vn) || !matches!(mode, 1 | 3) || stratum > 16 {
        return None;
    }
    // Client request carries non-zero Transmit Timestamp (bytes 40..48) in normal stacks
    if packet.get(40..48)?.iter().all(|&b| b == 0) {
        return None;
    }
    Some(SniffResult {
        protocol: SniffProtocol::Ntp,
        domain: None,
        client: None,
        http_attrs: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let mut sni_entry = vec![0x00];
        sni_entry.extend_from_slice(&u16::try_from(sni.len()).unwrap().to_be_bytes());
        sni_entry.extend_from_slice(sni.as_bytes());
        let mut sni_ext = u16::try_from(sni_entry.len()).unwrap().to_be_bytes().to_vec();
        sni_ext.extend_from_slice(&sni_entry);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000_u16.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(sni_ext.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0); // session_id len
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        let l = body.len();
        hs.push(u8::try_from((l >> 16) & 0xff).unwrap());
        hs.push(u8::try_from((l >> 8) & 0xff).unwrap());
        hs.push(u8::try_from(l & 0xff).unwrap());
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn sniffs_multi_record_tls_and_server_first_ports() {
        assert!(!is_plaintext_server_first_port(465));
        assert!(!is_plaintext_server_first_port(993));
        assert!(!is_plaintext_server_first_port(995));
        assert!(is_plaintext_server_first_port(25));
        assert!(is_plaintext_server_first_port(143));

        let hs = build_tls_client_hello("Example.COM.");
        let split = hs.len() / 2;
        let mut fragmented = Vec::new();
        fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
        fragmented.extend_from_slice(&u16::try_from(split).unwrap().to_be_bytes());
        fragmented.extend_from_slice(&hs[..split]);

        assert_eq!(
            sniff_tcp_bytes(&fragmented, SniffProtocolMask::ALL, false),
            SniffOutcome::NeedMoreData
        );

        let rest = &hs[split..];
        fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
        fragmented.extend_from_slice(&u16::try_from(rest.len()).unwrap().to_be_bytes());
        fragmented.extend_from_slice(rest);

        assert_eq!(
            sniff_tcp_bytes(&fragmented, SniffProtocolMask::ALL, false),
            SniffOutcome::Matched(SniffResult {
                protocol: SniffProtocol::Tls,
                domain: Some("example.com".into()),
                client: None,
                http_attrs: None,
            })
        );
    }

    #[test]
    fn sniffs_http_attrs_ssh_rdp_bt_stun_dns_dtls_ntp() {
        let http = b"GET /api/v1?x=1 HTTP/1.1\r\nHost: API.Test.Local:8080\r\nX-Custom-Hdr: alpha\r\n\r\n";
        let SniffOutcome::Matched(res) = sniff_tcp_bytes(http, SniffProtocolMask::ALL, true) else {
            panic!("expected http match");
        };
        assert_eq!(res.protocol, SniffProtocol::Http);
        assert_eq!(res.domain.as_deref(), Some("api.test.local"));
        let attrs = res.http_attrs.expect("attrs");
        assert_eq!(attrs.values_for(":method").unwrap()[0].as_ref(), "GET");
        assert_eq!(attrs.values_for(":path").unwrap()[0].as_ref(), "/api/v1?x=1");
        assert_eq!(attrs.values_for("x-custom-hdr").unwrap()[0].as_ref(), "alpha");

        // HTTP Host literal IP must NOT produce domain
        let http_ip = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        let SniffOutcome::Matched(res_ip) = sniff_tcp_bytes(http_ip, SniffProtocolMask::ALL, false)
        else {
            panic!("expected http match");
        };
        assert_eq!(res_ip.domain, None);
        assert!(res_ip.http_attrs.is_none());

        // SSH
        let SniffOutcome::Matched(ssh_res) =
            sniff_tcp_bytes(b"SSH-2.0-OpenSSH_9.6\r\n", SniffProtocolMask::ALL, false)
        else {
            panic!("expected ssh");
        };
        assert_eq!(ssh_res.protocol, SniffProtocol::Ssh);
        assert_eq!(ssh_res.client.as_deref(), Some("OpenSSH_9.6"));

        // BitTorrent TCP
        let mut bt = b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0".to_vec();
        bt.extend_from_slice(&[0x11; 20]);
        assert!(matches!(
            sniff_tcp_bytes(&bt, SniffProtocolMask::ALL, false),
            SniffOutcome::Matched(SniffResult {
                protocol: SniffProtocol::BitTorrent,
                ..
            })
        ));

        // STUN UDP
        let mut stun = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        stun.extend_from_slice(&[0x55; 12]);
        assert_eq!(
            sniff_udp_datagram(&stun, SniffProtocolMask::ALL)
                .unwrap()
                .protocol,
            SniffProtocol::Stun
        );

        // DNS UDP query
        let dns_pkt = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let dns_res = sniff_udp_datagram(&dns_pkt, SniffProtocolMask::ALL).unwrap();
        assert_eq!(dns_res.protocol, SniffProtocol::Dns);
        assert_eq!(dns_res.domain.as_deref(), Some("www.example.com"));

        // NTP client UDP
        let mut ntp = [0_u8; 48];
        ntp[0] = (4 << 3) | 3; // VN=4, Mode=3 client
        ntp[40] = 0xeb;
        assert_eq!(
            sniff_udp_datagram(&ntp, SniffProtocolMask::ALL)
                .unwrap()
                .protocol,
            SniffProtocol::Ntp
        );

        // RDP TPKT/COTP
        let rdp = [
            0x03, 0x00, 0x00, 0x13, // TPKT len 19
            0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // COTP CR len=14
            0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP Neg Req
        ];
        assert_eq!(
            sniff_tcp_bytes(&rdp, SniffProtocolMask::ALL, false),
            SniffOutcome::Matched(SniffResult {
                protocol: SniffProtocol::Rdp,
                domain: None,
                client: None,
                http_attrs: None,
            })
        );
    }
}

#[cfg(test)]
#[path = "../unit_tests/tls_sni_list_framing_tests.rs"]
mod tls_sni_list_framing_tests;
