// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Encrypted Client Hello (ECH) configuration plans and PEM/DER/PKCS#8 key decoders.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
use weneed_routing_core::{DnsResolverId, DomainName};
use zeroize::Zeroizing;

/// Validated single server-side ECH private key + `ECHConfig` entry.
#[derive(Clone, Eq, PartialEq)]
pub struct ServerEchKeyEntry {
    private_key: Zeroizing<Vec<u8>>,
    raw_config: Vec<u8>,
    kem_id: u16,
    public_name: Box<str>,
}

impl ServerEchKeyEntry {
    /// Borrows the raw HPKE private key scalar bytes (`X25519`/`P-256`/`P-384`/`P-521`).
    #[must_use]
    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }

    /// Borrows the serialized single `ECHConfig` (`[0xfe, 0x0d, len_hi, len_lo, ...]`).
    #[must_use]
    pub fn raw_config(&self) -> &[u8] {
        &self.raw_config
    }

    #[must_use]
    pub const fn kem_id(&self) -> u16 {
        self.kem_id
    }

    #[must_use]
    pub fn public_name(&self) -> &str {
        &self.public_name
    }
}

impl fmt::Debug for ServerEchKeyEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerEchKeyEntry")
            .field("kem_id", &self.kem_id)
            .field("public_name", &self.public_name)
            .field("raw_config_len", &self.raw_config.len())
            .field("private_key", &"[redacted]")
            .finish()
    }
}

/// Source of server-side ECH keyset material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerEchSource {
    Inline {
        keys: Box<[ServerEchKeyEntry]>,
        retry_config_list: Box<[u8]>,
    },
    File {
        path: PathBuf,
        auto_reload: bool,
        initial_keys: Box<[ServerEchKeyEntry]>,
        initial_retry_config_list: Box<[u8]>,
    },
}

/// Validated server-side ECH plan carried by `RawTlsServerPlan`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerEchPlan {
    pub source: ServerEchSource,
}

impl ServerEchPlan {
    #[must_use]
    pub fn initial_keys(&self) -> &[ServerEchKeyEntry] {
        match &self.source {
            ServerEchSource::Inline { keys, .. }
            | ServerEchSource::File { initial_keys: keys, .. } => keys,
        }
    }

    #[must_use]
    pub fn initial_retry_config_list(&self) -> &[u8] {
        match &self.source {
            ServerEchSource::Inline {
                retry_config_list, ..
            }
            | ServerEchSource::File {
                initial_retry_config_list: retry_config_list,
                ..
            } => retry_config_list,
        }
    }
}

/// Deterministic outer ALPN policy for ECH `ClientHelloOuter`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ClientEchOuterAlpn {
    /// Omitted in JSON (route B, Chrome 133 / Firefox 148 / Go 1.26.8 / sing-box / Mihomo):
    /// `ClientHelloOuter` follows the effective `ClientHelloInner` ALPN, and a non-empty value is
    /// referenced through `ech_outer_extensions (0xfd00)`.
    #[default]
    DefaultCarrier,
    /// Explicit `[]`: omit the ALPN extension from `ClientHelloOuter` (stream carriers only).
    Omit,
    /// Explicit non-empty deduplicated ALPN list forced on `ClientHelloOuter`; still compressed
    /// into `0xfd00` when it equals the inner ALPN.
    Explicit(Box<[Box<str>]>),
}

impl ClientEchOuterAlpn {
    /// The explicit `ClientHelloOuter` ALPN override as wire protocol byte strings.
    ///
    /// `None` means no override: the outer hello reuses the inner ALPN (route B). `Some(vec![])`
    /// omits the outer ALPN extension.
    #[must_use]
    pub fn outer_override_wire(&self) -> Option<Vec<Vec<u8>>> {
        match self {
            Self::DefaultCarrier => None,
            Self::Omit => Some(Vec::new()),
            Self::Explicit(list) => Some(list.iter().map(|s| s.as_bytes().to_vec()).collect()),
        }
    }
}

/// Source of RFC 9849 `ECHConfigList` bytes for client ECH.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientEchSource {
    StaticInline {
        config_list: Arc<[u8]>,
        public_names: Box<[Box<str>]>,
    },
    StaticFile {
        path: PathBuf,
        initial_config_list: Arc<[u8]>,
        initial_public_names: Box<[Box<str>]>,
        auto_reload: bool,
    },
    DynamicDns {
        query_server_name: Box<str>,
        domain_resolver: Option<DnsResolverId>,
        domain_resolver_tag: Option<Box<str>>,
    },
}

/// Typed client ECH configuration attached to outbound, XHTTP download, DNS, and remote rule-set TLS plans.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientEchPlan {
    pub source: ClientEchSource,
    pub outer_alpn: ClientEchOuterAlpn,
    pub allow_no_record_fallback: bool,
}

impl ClientEchPlan {
    /// Returns known static `public_name` hostnames declared by `ECHConfigList` when static.
    #[must_use]
    pub fn static_public_names(&self) -> Option<&[Box<str>]> {
        match &self.source {
            ClientEchSource::StaticInline { public_names, .. }
            | ClientEchSource::StaticFile {
                initial_public_names: public_names,
                ..
            } => Some(public_names),
            ClientEchSource::DynamicDns { .. } => None,
        }
    }
}

/// Decodes RFC 9934 `-----BEGIN ECHCONFIG-----`, `sing-box` `-----BEGIN ECH CONFIGS-----`, or
/// standard Base64 `ECHConfigList` text and extracts canonical lowercase `public_name` entries.
///
/// # Errors
/// Returns a static diagnostic reason if the text is empty, malformed Base64, uses private-key
/// headers, or does not contain a valid v18 (`0xfe0d`) `ECHConfigList`.
pub fn decode_ech_config_list_text(text: &str) -> Result<(Vec<u8>, Vec<Box<str>>), &'static str> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("ECH config text must not be empty");
    }
    let raw_bytes = if trimmed.contains("-----BEGIN ") {
        decode_ech_pem(trimmed)?
    } else {
        decode_ech_base64(trimmed)?
    };
    let public_names = parse_ech_config_list_public_names(&raw_bytes)?;
    Ok((raw_bytes, public_names))
}

/// Extracts canonical lowercase `public_name` hostnames from binary `ECHConfigList` wire bytes.
///
/// # Errors
/// Returns a static diagnostic reason if `ECHConfigList` framing or v18 `ECHConfigContents` is invalid.
pub fn parse_ech_config_list_public_names(bytes: &[u8]) -> Result<Vec<Box<str>>, &'static str> {
    let Some((&[len_hi, len_lo], mut rest)) = bytes.split_first_chunk::<2>() else {
        return Err("ECHConfigList is truncated");
    };
    let list_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if list_len == 0 || list_len != rest.len() {
        return Err("invalid ECHConfigList outer length");
    }
    let mut public_names: Vec<Box<str>> = Vec::new();
    while !rest.is_empty() {
        let Some((&[v0, v1, l0, l1], after_hdr)) = rest.split_first_chunk::<4>() else {
            return Err("truncated ECHConfig header");
        };
        let version = u16::from_be_bytes([v0, v1]);
        let cfg_len = usize::from(u16::from_be_bytes([l0, l1]));
        let Some((cfg_body, next)) = after_hdr.split_at_checked(cfg_len) else {
            return Err("truncated ECHConfig body");
        };
        rest = next;
        if version == 0xfe0d {
            let public_name = parse_v18_public_name(cfg_body)?;
            if !public_names.iter().any(|existing| existing.as_ref() == public_name) {
                public_names.push(public_name.into_boxed_str());
            }
        }
    }
    if public_names.is_empty() {
        return Err("ECHConfigList contains no supported RFC 9849 v18 entry");
    }
    Ok(public_names)
}

struct ParsedV18EchContents {
    kem_id: u16,
    cipher_suites: Vec<(u16, u16)>,
    public_name: String,
}

fn parse_v18_ech_contents(body: &[u8]) -> Result<ParsedV18EchContents, &'static str> {
    let Some((&[_, kem_hi, kem_lo, pk_hi, pk_lo], after_hdr)) = body.split_first_chunk::<5>() else {
        return Err("truncated ECHConfigContents");
    };
    let kem_id = u16::from_be_bytes([kem_hi, kem_lo]);
    let pk_len = usize::from(u16::from_be_bytes([pk_hi, pk_lo]));
    if pk_len == 0 {
        return Err("invalid ECH HPKE public_key length");
    }
    let Some((_, after_pk)) = after_hdr.split_at_checked(pk_len) else {
        return Err("invalid ECH HPKE public_key length");
    };
    let Some((&[s_hi, s_lo], after_suites_len)) = after_pk.split_first_chunk::<2>() else {
        return Err("invalid ECH HPKE public_key length");
    };
    let suites_len = usize::from(u16::from_be_bytes([s_hi, s_lo]));
    if suites_len < 4 || !suites_len.is_multiple_of(4) {
        return Err("invalid ECH cipher_suites length");
    }
    let Some((suites_bytes, after_suites)) = after_suites_len.split_at_checked(suites_len) else {
        return Err("invalid ECH cipher_suites length");
    };
    let Some((&[_, name_len_byte], after_name_hdr)) = after_suites.split_first_chunk::<2>() else {
        return Err("invalid ECH cipher_suites length");
    };
    let mut cipher_suites = Vec::with_capacity(suites_len / 4);
    for &[k0, k1, a0, a1] in suites_bytes.as_chunks::<4>().0 {
        let kdf_id = u16::from_be_bytes([k0, k1]);
        let aead_id = u16::from_be_bytes([a0, a1]);
        cipher_suites.push((kdf_id, aead_id));
    }
    let name_len = usize::from(name_len_byte);
    if name_len == 0 {
        return Err("invalid ECH public_name length");
    }
    let Some((name_bytes, after_name)) = after_name_hdr.split_at_checked(name_len) else {
        return Err("invalid ECH public_name length");
    };
    let Some((&[e_hi, e_lo], ext_bytes)) = after_name.split_first_chunk::<2>() else {
        return Err("invalid ECH public_name length");
    };
    let ext_len = usize::from(u16::from_be_bytes([e_hi, e_lo]));
    if ext_len != ext_bytes.len() {
        return Err("invalid ECH extensions length");
    }
    let mut remaining_exts = ext_bytes;
    let mut seen = std::collections::BTreeSet::new();
    while !remaining_exts.is_empty() {
        let Some((ext_item_hdr, ext_payload_tail)) = remaining_exts.split_first_chunk::<4>() else {
            return Err("truncated ECH extension header");
        };
        if !seen.insert([ext_item_hdr[0], ext_item_hdr[1]]) {
            return Err("duplicate ECH extension");
        }
        let data_len = usize::from(u16::from_be_bytes([ext_item_hdr[2], ext_item_hdr[3]]));
        let Some((_, rest_exts)) = ext_payload_tail.split_at_checked(data_len) else {
            return Err("truncated ECH extension data");
        };
        remaining_exts = rest_exts;
    }
    let name_str = std::str::from_utf8(name_bytes).map_err(|_| "non-UTF8 ECH public_name")?;
    if !name_str.is_ascii() || name_str.len() > 253 {
        return Err("ECH public_name must be a valid DNS hostname");
    }
    let bare_name = name_str;
    if bare_name.is_empty() {
        return Err("ECH public_name must be a valid DNS hostname");
    }
    for label in bare_name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("ECH public_name must be a valid DNS hostname");
        }
    }
    let final_label = bare_name.rsplit_once('.').map_or(bare_name, |(_, tail)| tail);
    let all_digits = final_label.bytes().all(|b| b.is_ascii_digit());
    let hex_literal = final_label
        .strip_prefix("0x")
        .or_else(|| final_label.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if all_digits || hex_literal {
        return Err("ECH public_name must be a valid DNS hostname");
    }
    let public_name = DomainName::from_hostname(name_str)
        .map(|d| d.as_str().to_owned())
        .map_err(|_| "ECH public_name must be a valid DNS hostname")?;
    Ok(ParsedV18EchContents {
        kem_id,
        cipher_suites,
        public_name,
    })
}

fn parse_v18_public_name(body: &[u8]) -> Result<String, &'static str> {
    Ok(parse_v18_ech_contents(body)?.public_name)
}

fn decode_ech_pem(text: &str) -> Result<Vec<u8>, &'static str> {
    for (begin, end) in [
        ("-----BEGIN ECHCONFIG-----", "-----END ECHCONFIG-----"),
        ("-----BEGIN ECH CONFIGS-----", "-----END ECH CONFIGS-----"),
    ] {
        if let Some(after_begin) = text.split_once(begin).map(|(_, tail)| tail) {
            let Some((body, rest)) = after_begin.split_once(end) else {
                return Err("unterminated ECH PEM block");
            };
            if rest.contains("-----BEGIN ") {
                return Err("expected a single ECHConfigList PEM block");
            }
            return decode_ech_base64(body);
        }
    }
    Err("expected RFC 9934 ECHCONFIG or ECH CONFIGS PEM block")
}

fn decode_ech_base64(text: &str) -> Result<Vec<u8>, &'static str> {
    let cleaned: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err("empty Base64 ECHConfigList");
    }
    if cleaned.contains('-') || cleaned.contains('_') {
        if cleaned.contains('=') {
            Base64Url::decode_vec(&cleaned).map_err(|_| "invalid Base64 ECHConfigList")
        } else {
            Base64UrlUnpadded::decode_vec(&cleaned)
                .or_else(|_| Base64Url::decode_vec(&cleaned))
                .map_err(|_| "invalid Base64 ECHConfigList")
        }
    } else if cleaned.contains('=') {
        Base64::decode_vec(&cleaned)
            .or_else(|_| Base64Url::decode_vec(&cleaned))
            .map_err(|_| "invalid Base64 ECHConfigList")
    } else {
        Base64Unpadded::decode_vec(&cleaned)
            .or_else(|_| Base64::decode_vec(&cleaned))
            .or_else(|_| Base64UrlUnpadded::decode_vec(&cleaned))
            .map_err(|_| "invalid Base64 ECHConfigList")
    }
}

/// Decodes server-side ECH keyset material from any supported format (`ECH KEYS` PEM,
/// paired RFC 9934 `PRIVATE KEY` + `ECHCONFIG` PEM, or Xray binary Base64) into
/// validated key entries plus the canonical `ECHConfigList` retry payload.
///
/// # Errors
/// Returns a static diagnostic reason if the text is empty, structurally malformed,
/// contains unsupported KEM/HPKE suites, or has mismatched private-key scalar lengths.
pub fn decode_server_ech_keys_text(
    text: &str,
) -> Result<(Vec<ServerEchKeyEntry>, Vec<u8>), &'static str> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("server ECH key text must not be empty");
    }
    let entries = if trimmed.contains("-----BEGIN ") {
        decode_server_ech_pem_blocks(trimmed)?
    } else {
        let raw = decode_ech_base64(trimmed)?;
        decode_ech_key_pairs_bytes(&raw)?
    };
    if entries.is_empty() {
        return Err("server ECH keyset must contain at least one key pair");
    }
    let retry_len: usize = entries.iter().map(|entry| entry.raw_config.len()).sum();
    let Ok(retry_len_u16) = u16::try_from(retry_len) else {
        return Err("combined server ECH retry config list exceeds u16::MAX");
    };
    let mut retry_config_list = Vec::with_capacity(2 + retry_len);
    retry_config_list.extend_from_slice(&retry_len_u16.to_be_bytes());
    for entry in &entries {
        retry_config_list.extend_from_slice(&entry.raw_config);
    }
    Ok((entries, retry_config_list))
}

fn scan_pem_blocks(mut text: &str) -> Result<Vec<(&str, Vec<u8>)>, &'static str> {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const END_PREFIX: &str = "-----END ";
    const MARKER_SUFFIX: &str = "-----";

    let mut blocks = Vec::new();
    while !text.is_empty() {
        let Some((before, after_begin_prefix)) = text.split_once(BEGIN_PREFIX) else {
            if !text.trim().is_empty() {
                return Err("unexpected non-PEM text in ECH key material");
            }
            break;
        };
        if !before.trim().is_empty() {
            return Err("unexpected text before PEM BEGIN marker");
        }
        let Some((label, after_begin_marker)) = after_begin_prefix.split_once(MARKER_SUFFIX) else {
            return Err("malformed PEM BEGIN header");
        };
        if label.is_empty() || label.contains('\n') || label.contains('\r') {
            return Err("invalid PEM block label");
        }
        let Some((body, after_end_prefix)) = after_end_prefix_split(after_begin_marker, END_PREFIX)
        else {
            return Err("unterminated PEM block");
        };
        let Some((end_label, rest)) = after_end_prefix.split_once(MARKER_SUFFIX) else {
            return Err("malformed PEM END footer");
        };
        if end_label != label {
            return Err("mismatched PEM BEGIN/END block labels");
        }
        let payload = decode_ech_base64(body)?;
        blocks.push((label, payload));
        text = rest;
    }
    if blocks.is_empty() {
        return Err("no PEM blocks found in server ECH key text");
    }
    Ok(blocks)
}

fn after_end_prefix_split<'a>(input: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    input.split_once(marker)
}

fn decode_server_ech_pem_blocks(text: &str) -> Result<Vec<ServerEchKeyEntry>, &'static str> {
    let blocks = scan_pem_blocks(text)?;
    if blocks.iter().any(|(label, _)| *label == "ECH KEYS") {
        let mut entries = Vec::new();
        let mut saw_ech_keys = false;
        for (label, payload) in blocks {
            match label {
                "ECH KEYS" => {
                    if saw_ech_keys {
                        return Err("duplicate ECH KEYS PEM block");
                    }
                    saw_ech_keys = true;
                    entries.extend(decode_ech_key_pairs_bytes(&payload)?);
                }
                "ECH CONFIGS" | "ECHCONFIG" => {}
                _ => return Err("unexpected PEM block alongside ECH KEYS"),
            }
        }
        return Ok(entries);
    }

    let (pairs, remainder) = blocks.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("RFC 9934 ECH PEM must contain paired PRIVATE KEY and ECHCONFIG blocks");
    }
    let mut entries = Vec::with_capacity(pairs.len());
    for [(sk_label, pkcs8_der), (cfg_label, cfg_bytes)] in pairs {
        if *sk_label != "PRIVATE KEY" || *cfg_label != "ECHCONFIG" {
            return Err("RFC 9934 ECH PEM blocks must appear as PRIVATE KEY followed by ECHCONFIG");
        }
        let (kem_id, scalar) = extract_pkcs8_hpke_scalar(pkcs8_der)?;
        entries.push(build_server_ech_entry(scalar, cfg_bytes, Some(kem_id))?);
    }
    Ok(entries)
}

fn decode_ech_key_pairs_bytes(mut raw: &[u8]) -> Result<Vec<ServerEchKeyEntry>, &'static str> {
    if raw.is_empty() {
        return Err("empty binary ECH keyset");
    }
    let mut entries = Vec::new();
    while !raw.is_empty() {
        let Some((&[sk_hi, sk_lo], after_sk_len)) = raw.split_first_chunk::<2>() else {
            return Err("truncated ECH private key length");
        };
        let sk_len = usize::from(u16::from_be_bytes([sk_hi, sk_lo]));
        if sk_len == 0 {
            return Err("invalid ECH private key length");
        }
        let Some((sk_bytes, after_sk)) = after_sk_len.split_at_checked(sk_len) else {
            return Err("invalid ECH private key length");
        };
        let Some((&[cfg_hi, cfg_lo], after_cfg_len)) = after_sk.split_first_chunk::<2>() else {
            return Err("invalid ECH private key length");
        };
        let sk = Zeroizing::new(sk_bytes.to_vec());
        let cfg_len = usize::from(u16::from_be_bytes([cfg_hi, cfg_lo]));
        if cfg_len == 0 {
            return Err("invalid ECH config length in key pair");
        }
        let Some((cfg, next)) = after_cfg_len.split_at_checked(cfg_len) else {
            return Err("invalid ECH config length in key pair");
        };
        raw = next;
        entries.push(build_server_ech_entry(sk, cfg, None)?);
    }
    Ok(entries)
}

fn normalize_single_ech_config(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let Some((&[b0, b1, b2, b3], after_four)) = bytes.split_first_chunk::<4>() else {
        return Err("truncated server ECHConfig");
    };
    if b0 == 0xfe && b1 == 0x0d {
        let body_len = usize::from(u16::from_be_bytes([b2, b3]));
        if body_len != after_four.len() {
            return Err("invalid server ECHConfig length");
        }
        return Ok(bytes.to_vec());
    }
    let list_len = usize::from(u16::from_be_bytes([b0, b1]));
    if let Some((_, inner)) = bytes.split_at_checked(2)
        && list_len >= 4
        && list_len == inner.len()
        && let Some((&[0xfe, 0x0d, l0, l1], inner_body)) = inner.split_first_chunk::<4>()
    {
        let body_len = usize::from(u16::from_be_bytes([l0, l1]));
        if body_len == inner_body.len() {
            return Ok(inner.to_vec());
        }
    }
    Err("expected v18 (0xfe0d) ECHConfig")
}

fn build_server_ech_entry(
    private_key: Zeroizing<Vec<u8>>,
    raw_cfg_bytes: &[u8],
    expected_kem: Option<u16>,
) -> Result<ServerEchKeyEntry, &'static str> {
    let raw_config = normalize_single_ech_config(raw_cfg_bytes)?;
    let Some((_, config_body)) = raw_config.split_at_checked(4) else {
        return Err("truncated server ECHConfig");
    };
    let contents = parse_v18_ech_contents(config_body)?;
    if let Some(kem) = expected_kem
        && kem != contents.kem_id
    {
        return Err("ECH PRIVATE KEY algorithm does not match ECHCONFIG HPKE KEM");
    }
    let (expected_sk_len, expected_kdf_id) = match contents.kem_id {
        0x0010 | 0x0020 => (32usize, 0x0001u16), // P-256 or X25519 + HKDF-SHA256
        0x0011 => (48usize, 0x0002u16),          // P-384 + HKDF-SHA384
        0x0012 => (66usize, 0x0003u16),          // P-521 + HKDF-SHA512
        _ => return Err("unsupported ECH HPKE KEM in server keyset"),
    };
    if private_key.len() != expected_sk_len {
        return Err("server ECH private key length does not match HPKE KEM");
    }
    if !contents
        .cipher_suites
        .iter()
        .any(|(kdf, aead)| *kdf == expected_kdf_id && matches!(*aead, 0x0001..=0x0003))
    {
        return Err("ECHConfig advertises no HPKE cipher suite supported by runtime");
    }
    Ok(ServerEchKeyEntry {
        private_key,
        raw_config,
        kem_id: contents.kem_id,
        public_name: contents.public_name.into_boxed_str(),
    })
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let Some((&[tag, len_byte], after_hdr)) = input.split_first_chunk::<2>() else {
        return Err("truncated ASN.1 DER element");
    };
    let (len, rest) = if len_byte < 0x80 {
        (usize::from(len_byte), after_hdr)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return Err("invalid ASN.1 DER length encoding");
        }
        let Some((len_bytes, rest)) = after_hdr.split_at_checked(count) else {
            return Err("invalid ASN.1 DER length encoding");
        };
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 || (count > 1 && len_bytes.first() == Some(&0)) {
            return Err("non-canonical ASN.1 DER length");
        }
        (len, rest)
    };
    let Some((val, tail)) = rest.split_at_checked(len) else {
        return Err("ASN.1 DER value exceeds enclosing buffer");
    };
    Ok((tag, val, tail))
}

fn extract_pkcs8_hpke_scalar(der: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>), &'static str> {
    const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

    let (tag, outer, trailing) = read_der_tlv(der)?;
    if tag != 0x30 || !trailing.is_empty() {
        return Err("invalid PKCS#8 PrivateKeyInfo outer SEQUENCE");
    }
    let (vtag, ver, rest) = read_der_tlv(outer)?;
    if vtag != 0x02 || (ver != [0x00] && ver != [0x01]) {
        return Err("unsupported PKCS#8 PrivateKeyInfo version");
    }
    let (atag, alg_seq, rest) = read_der_tlv(rest)?;
    if atag != 0x30 {
        return Err("invalid PKCS#8 AlgorithmIdentifier");
    }
    let (oid_tag, alg_oid, alg_params) = read_der_tlv(alg_seq)?;
    if oid_tag != 0x06 {
        return Err("missing PKCS#8 AlgorithmIdentifier OID");
    }
    let (pk_tag, pk_octet, _) = read_der_tlv(rest)?;
    if pk_tag != 0x04 {
        return Err("missing PKCS#8 privateKey OCTET STRING");
    }
    if alg_oid == OID_X25519 {
        if !alg_params.is_empty() {
            let (ptag, pval, ptail) = read_der_tlv(alg_params)?;
            if ptag != 0x05 || !pval.is_empty() || !ptail.is_empty() {
                return Err("unexpected X25519 PKCS#8 algorithm parameters");
            }
        }
        let (inner_tag, scalar, inner_tail) = read_der_tlv(pk_octet)?;
        if inner_tag != 0x04 || !inner_tail.is_empty() || scalar.len() != 32 {
            return Err("invalid X25519 PKCS#8 scalar OCTET STRING");
        }
        return Ok((0x0020, Zeroizing::new(scalar.to_vec())));
    }
    if alg_oid == OID_EC_PUBLIC_KEY {
        let (ptag, curve_oid, ptail) = read_der_tlv(alg_params)?;
        if ptag != 0x06 || !ptail.is_empty() {
            return Err("missing EC named curve OID in PKCS#8 PRIVATE KEY");
        }
        let (kem_id, expected_len) = match curve_oid {
            OID_P256 => (0x0010u16, 32usize),
            OID_P384 => (0x0011u16, 48usize),
            OID_P521 => (0x0012u16, 66usize),
            _ => return Err("unsupported EC curve OID in server ECH PRIVATE KEY"),
        };
        let (ec_tag, ec_seq, ec_tail) = read_der_tlv(pk_octet)?;
        if ec_tag != 0x30 || !ec_tail.is_empty() {
            return Err("invalid SEC1 ECPrivateKey inside PKCS#8 PRIVATE KEY");
        }
        let (evtag, ever, erest) = read_der_tlv(ec_seq)?;
        if evtag != 0x02 || ever != [0x01] {
            return Err("invalid ECPrivateKey version");
        }
        let (ktag, scalar, _) = read_der_tlv(erest)?;
        if ktag != 0x04 || scalar.is_empty() || scalar.len() > expected_len {
            return Err("invalid ECPrivateKey scalar length");
        }
        let mut padded = Zeroizing::new(vec![0u8; expected_len]);
        let Some((_, dst)) = padded.split_at_mut_checked(expected_len - scalar.len()) else {
            return Err("invalid ECPrivateKey scalar length");
        };
        dst.copy_from_slice(scalar);
        return Ok((kem_id, padded));
    }
    Err("unsupported HPKE PKCS#8 PRIVATE KEY algorithm")
}

#[cfg(test)]
#[path = "../unit_tests/ech_public_name_tests.rs"]
mod ech_public_name_tests;

#[cfg(test)]
#[path = "../unit_tests/ech_extension_tests.rs"]
mod ech_extension_tests;
