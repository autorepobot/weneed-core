// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;

use http::header::COOKIE;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use weneed_config_adapter::{MetadataPlacement, UplinkDataPlacement, XhttpMode, XhttpPlan};
use weneed_transport_core::{PacketInboxLimits, PacketLimitsError};

pub const DEFAULT_MAX_EACH_PACKET_BYTES: usize = 1_000_000;
const DEFAULT_MAX_BUFFERED_PACKETS: usize = 30;

/// Physical peer supplied by the owning HTTP connection, outside wire headers.
#[derive(Clone, Copy)]
pub struct XhttpRequestPeer(pub Option<SocketAddr>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XhttpApplicationRequestPlanError {
    InvalidMetadataHeader(&'static str),
    InvalidUplinkMethod,
    InvalidUplinkDataHeader,
    InvalidPacketPayloadLimit(i32),
    InvalidBufferedPacketLimit(i64),
    PacketLimits(PacketLimitsError),
}

impl fmt::Display for XhttpApplicationRequestPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadataHeader(field) => {
                write!(formatter, "invalid XHTTP {field} metadata header name")
            }
            Self::InvalidUplinkMethod => formatter.write_str("invalid XHTTP uplink method"),
            Self::InvalidUplinkDataHeader => {
                formatter.write_str("invalid XHTTP uplink data header prefix")
            }
            Self::InvalidPacketPayloadLimit(limit) => {
                write!(formatter, "XHTTP packet payload limit {limit} is invalid")
            }
            Self::InvalidBufferedPacketLimit(limit) => {
                write!(formatter, "XHTTP buffered packet limit {limit} is invalid")
            }
            Self::PacketLimits(error) => write!(formatter, "invalid packet limits: {error}"),
        }
    }
}

impl Error for XhttpApplicationRequestPlanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PacketLimits(error) => Some(error),
            Self::InvalidMetadataHeader(_)
            | Self::InvalidUplinkMethod
            | Self::InvalidUplinkDataHeader
            | Self::InvalidPacketPayloadLimit(_)
            | Self::InvalidBufferedPacketLimit(_) => None,
        }
    }
}

impl From<PacketLimitsError> for XhttpApplicationRequestPlanError {
    fn from(error: PacketLimitsError) -> Self {
        Self::PacketLimits(error)
    }
}

#[derive(Clone, Debug)]
pub struct XhttpApplicationRequestPlan {
    normalized_path: String,
    pub mode: XhttpMode,
    native: bool,
    allowed_uplink_methods: Box<[Method]>,
    session: MetadataSource,
    sequence: MetadataSource,
    pub data_placement: UplinkDataPlacement,
    data_key: String,
    default_data_key: bool,
    pub max_payload_bytes: usize,
}

impl XhttpApplicationRequestPlan {
    /// # Errors
    ///
    /// Returns `XhttpApplicationRequestPlanError` if validation, state transition, or transport execution fails.
    pub fn from_config(
        plan: &XhttpPlan,
    ) -> Result<(Self, PacketInboxLimits), XhttpApplicationRequestPlanError> {
        let mut max_payload_bytes = effective_payload_limit(plan)?;
        let max_buffered_packets = effective_buffered_packet_limit(plan)?;
        let packet_limits = if let Some(lim) = plan.native_inbound_limits() {
            let session_cap = usize::try_from(
                lim.max_session_buffered_bytes
                    .unwrap_or(lim.max_buffered_bytes)
                    .get(),
            )
            .unwrap_or(usize::MAX);
            if matches!(plan.mode(), XhttpMode::Auto | XhttpMode::PacketUp)
                || session_cap >= max_payload_bytes
            {
                PacketInboxLimits::from_bounds(max_buffered_packets, max_payload_bytes)?
                    .with_byte_capacity(session_cap)?
            } else {
                max_payload_bytes = session_cap;
                PacketInboxLimits::from_bounds(max_buffered_packets, session_cap)?
            }
        } else {
            PacketInboxLimits::from_bounds(max_buffered_packets, max_payload_bytes)?
        };
        let session = MetadataSource::from_config(
            plan.metadata().session().placement(),
            plan.metadata().session().key(),
            "session-ID",
        )?;
        let sequence = MetadataSource::from_config(
            plan.metadata().sequence().placement(),
            plan.metadata().sequence().key(),
            "sequence",
        )?;
        let data_key = plan.uplink().data_key().to_owned();
        let allowed_uplink_methods = plan.allowed_uplink_methods().iter()
            .map(|method| Method::from_bytes(method.as_bytes())
                .map_err(|_| XhttpApplicationRequestPlanError::InvalidUplinkMethod))
            .collect::<Result<_, _>>()?;
        if plan.uplink().data_placement() == UplinkDataPlacement::Header
            && !valid_header_prefix(&data_key)
        {
            return Err(XhttpApplicationRequestPlanError::InvalidUplinkDataHeader);
        }
        Ok((
            Self {
                normalized_path: normalize_path(plan.path()),
                mode: plan.mode(),
                native: plan.native().is_some(),
                allowed_uplink_methods,
                session,
                sequence,
                data_placement: plan.uplink().data_placement(),
                data_key,
                default_data_key: plan.uplink().uses_default_data_key(),
                max_payload_bytes,
            },
            packet_limits,
        ))
    }

    pub const fn is_native(&self) -> bool {
        self.native
    }

    pub fn native_role_rejection(
        &self,
        method: &Method,
        metadata: &ExtractedMetadata,
    ) -> Option<StatusCode> {
        if !self.native {
            return None;
        }
        let has_session = !metadata.session_id.is_empty();
        let has_sequence = !metadata.sequence.is_empty();
        if *method == Method::GET
            && has_session
            && !has_sequence
            && self.mode != XhttpMode::StreamOne
        {
            return None;
        }
        if *method == Method::CONNECT || *method == Method::TRACE {
            return Some(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !self.allowed_uplink_methods.is_empty() && !self.allowed_uplink_methods.contains(method) {
            return Some(StatusCode::METHOD_NOT_ALLOWED);
        }
        let accepted = match (has_session, has_sequence) {
            (true, true) => {
                return (!matches!(self.mode, XhttpMode::Auto | XhttpMode::PacketUp))
                    .then_some(StatusCode::BAD_REQUEST);
            }
            (true, false) => matches!(self.mode, XhttpMode::Auto | XhttpMode::StreamUp),
            (false, false) => matches!(
                self.mode,
                XhttpMode::Auto | XhttpMode::StreamOne | XhttpMode::StreamUp
            ),
            (false, true) => false,
        };
        if !accepted {
            return Some(StatusCode::BAD_REQUEST);
        }
        (*method == Method::GET || *method == Method::HEAD)
            .then_some(StatusCode::METHOD_NOT_ALLOWED)
    }

    /// # Errors
    ///
    /// Returns `MetadataExtractionError` if validation, state transition, or transport execution fails.
    pub fn extract_metadata(
        &self,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<ExtractedMetadata, MetadataExtractionError> {
        let path = percent_decode(uri.path().as_bytes())?;
        let path = std::str::from_utf8(&path).map_err(|_| MetadataExtractionError::Malformed)?;
        let suffix = path
            .strip_prefix(&self.normalized_path)
            .ok_or(MetadataExtractionError::PathMismatch)?;
        let query = uri.query().unwrap_or_default().as_bytes();
        let cookies = ParsedCookies::from_headers(headers);
        let mut path_index = 0_usize;
        let session_id = self
            .session
            .extract(suffix, &mut path_index, query, headers, &cookies, self.native)?;
        let sequence = self
            .sequence
            .extract(suffix, &mut path_index, query, headers, &cookies, self.native)?;
        if self.native
            && ((sequence.len() > 1 && sequence.starts_with('0'))
                || !sequence.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(MetadataExtractionError::Malformed);
        }
        Ok(ExtractedMetadata {
            session_id,
            sequence,
        })
    }

    /// # Errors
    ///
    /// Returns `PacketPayloadError` if validation, state transition, or transport execution fails.
    pub fn packet_prefix(
        &self,
        headers: &HeaderMap,
    ) -> Result<Vec<u8>, PacketPayloadError> {
        if self.native {
            collect_native_packet_prefix(headers, self)
        } else {
            collect_packet_payload_prefix(headers, self.data_placement, &self.data_key, self.max_payload_bytes)
        }
    }

    /// # Errors
    ///
    /// Returns `PacketPayloadError` if validation, state transition, or transport execution fails.
    pub fn finite_packet(
        &self,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<Vec<u8>, PacketPayloadError> {
        let mut payload = self.packet_prefix(headers)?;
        if packet_payload_uses_body(self.data_placement) {
            append_packet_payload_body(&mut payload, body, self.max_payload_bytes)?;
        }
        Ok(payload)
    }
}

#[derive(Clone, Debug)]
enum MetadataSource {
    Path,
    Query(String),
    Header(HeaderName),
    Cookie(String),
}

impl MetadataSource {
    fn from_config(
        placement: MetadataPlacement,
        key: &str,
        field: &'static str,
    ) -> Result<Self, XhttpApplicationRequestPlanError> {
        match placement {
            MetadataPlacement::Path => Ok(Self::Path),
            MetadataPlacement::Query => Ok(Self::Query(key.to_owned())),
            MetadataPlacement::Header => HeaderName::from_bytes(key.as_bytes())
                .map(Self::Header)
                .map_err(|_| XhttpApplicationRequestPlanError::InvalidMetadataHeader(field)),
            MetadataPlacement::Cookie => Ok(Self::Cookie(key.to_owned())),
        }
    }

    fn extract(
        &self,
        path_suffix: &str,
        path_index: &mut usize,
        raw_query: &[u8],
        headers: &HeaderMap,
        cookies: &ParsedCookies,
        strict: bool,
    ) -> Result<String, MetadataExtractionError> {
        match self {
            Self::Path => {
                let value = path_part(path_suffix, *path_index).unwrap_or_default();
                *path_index = path_index.saturating_add(1);
                Ok(value.to_owned())
            }
            Self::Query(key) => {
                let value = if strict {
                    first_metadata_value(query_values(raw_query, key.as_bytes()), true)?
                        .map(percent_decode_query)
                        .transpose()?
                        .unwrap_or_default()
                } else {
                    query_first_bytes(raw_query, key.as_bytes())
                };
                String::from_utf8(value).map_err(|_| MetadataExtractionError::Malformed)
            }
            Self::Header(key) => first_metadata_value(headers.get_all(key).iter(), strict)?
                .map_or(Ok(String::new()), header_string),
            Self::Cookie(key) => {
                let value = if strict {
                    match first_metadata_value(cookies.occurrences(key), true)? {
                        Some(Some(value)) => value,
                        Some(None) => return Err(MetadataExtractionError::Malformed),
                        None => &[],
                    }
                } else {
                    cookies.first(key).unwrap_or_default()
                };
                std::str::from_utf8(value)
                    .map(str::to_owned)
                    .map_err(|_| MetadataExtractionError::Malformed)
            }
        }
    }
}

fn first_metadata_value<T>(
    mut values: impl Iterator<Item = T>,
    strict: bool,
) -> Result<Option<T>, MetadataExtractionError> {
    let first = values.next();
    if strict && values.next().is_some() {
        return Err(MetadataExtractionError::Malformed);
    }
    Ok(first)
}

#[derive(Debug)]
pub struct ExtractedMetadata {
    pub session_id: String,
    pub sequence: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataExtractionError {
    PathMismatch,
    Malformed,
}

pub const DEFAULT_COOKIE_MAX_NUM: usize = 3_000;

#[derive(Debug)]
pub struct ParsedCookies<'headers> {
    values: Vec<(&'headers str, Option<&'headers [u8]>)>,
}

impl<'headers> ParsedCookies<'headers> {
    pub fn from_headers(headers: &'headers HeaderMap) -> Self {
        let mut count = 0_usize;
        for header in headers.get_all(COOKIE) {
            count = count.saturating_add(header.as_bytes().split(|byte| *byte == b';').count());
            if count > DEFAULT_COOKIE_MAX_NUM {
                return Self { values: Vec::new() };
            }
        }

        let mut values = Vec::new();
        if values.try_reserve(count).is_err() {
            return Self { values };
        }
        for header in headers.get_all(COOKIE) {
            let line = trim_ascii_space(header.as_bytes());
            for pair in line.split(|byte| *byte == b';') {
                let pair = trim_ascii_space(pair);
                if pair.is_empty() {
                    continue;
                }
                let (name, mut value) = pair
                    .iter()
                    .position(|byte| *byte == b'=')
                    .and_then(|separator| pair.split_at_checked(separator))
                    .map_or((pair, &[][..]), |(left, right)| {
                        (left, right.get(1..).unwrap_or(&[]))
                    });
                let name = trim_ascii_space(name);
                if !valid_cookie_name(name) {
                    continue;
                }
                if let Some(stripped) = value
                    .strip_prefix(b"\"")
                    .and_then(|rest| rest.strip_suffix(b"\""))
                {
                    value = stripped;
                }
                let Ok(name) = std::str::from_utf8(name) else {
                    continue;
                };
                let value = value.iter().copied().all(valid_cookie_value_byte).then_some(value);
                values.push((name, value));
            }
        }
        Self { values }
    }

    #[must_use]
    pub fn first(&self, name: &str) -> Option<&'headers [u8]> {
        self.occurrences(name).flatten().next()
    }

    pub fn occurrences<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = Option<&'headers [u8]>> + 'a {
        self.values
            .iter()
            .filter_map(move |(candidate, value)| (*candidate == name).then_some(*value))
    }
}

fn valid_cookie_value_byte(byte: u8) -> bool {
    (0x20..0x7f).contains(&byte) && byte != b'"' && byte != b';' && byte != b'\\'
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketPayloadError {
    Malformed,
    TooLarge,
    AllocationFailed,
}

fn collect_packet_payload_prefix(
    headers: &HeaderMap,
    placement: UplinkDataPlacement,
    data_key: &str,
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    let mut payload = Vec::new();
    payload
        .try_reserve(maximum.min(64 * 1024))
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    if matches!(
        placement,
        UplinkDataPlacement::Auto | UplinkDataPlacement::Header
    ) {
        if valid_header_prefix(data_key) {
            let encoded = collect_indexed_headers(headers, data_key, maximum)?;
            append_decoded(&mut payload, &encoded, maximum)?;
        } else if placement == UplinkDataPlacement::Header {
            return Err(PacketPayloadError::Malformed);
        }
    }
    if matches!(
        placement,
        UplinkDataPlacement::Auto | UplinkDataPlacement::Cookie
    ) {
        let encoded = collect_indexed_cookies(headers, data_key, maximum - payload.len())?;
        append_decoded(&mut payload, &encoded, maximum)?;
    }
    Ok(payload)
}

#[must_use]
pub const fn packet_payload_uses_body(placement: UplinkDataPlacement) -> bool {
    matches!(
        placement,
        UplinkDataPlacement::Auto | UplinkDataPlacement::Body
    )
}

/// # Errors
///
/// Returns `PacketPayloadError` if validation, state transition, or transport execution fails.
pub fn append_packet_payload_body(
    payload: &mut Vec<u8>,
    body: &[u8],
    maximum: usize,
) -> Result<(), PacketPayloadError> {
    let next = payload
        .len()
        .checked_add(body.len())
        .ok_or(PacketPayloadError::TooLarge)?;
    if next > maximum {
        return Err(PacketPayloadError::TooLarge);
    }
    payload
        .try_reserve(body.len())
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    payload.extend_from_slice(body);
    Ok(())
}

fn collect_native_packet_prefix(
    headers: &HeaderMap,
    plan: &XhttpApplicationRequestPlan,
) -> Result<Vec<u8>, PacketPayloadError> {
    use UplinkDataPlacement::{Auto, Cookie, Header};

    let mut payload = Vec::new();
    if matches!(plan.data_placement, Auto | Header) {
        let fields = headers.iter().map(|(name, value)| (name.as_str(), Some(value.as_bytes())));
        let key = plan.data_key.to_ascii_lowercase();
        let encoded = collect_canonical_fragments(fields, &key, '-', plan.max_payload_bytes)?;
        append_decoded(&mut payload, &encoded, plan.max_payload_bytes)?;
    }
    if matches!(plan.data_placement, Auto | Cookie) {
        let cookies = ParsedCookies::from_headers(headers);
        let remaining = plan.max_payload_bytes - payload.len();
        let encoded = if plan.data_placement == Auto && plan.default_data_key {
            let primary = collect_canonical_fragments(cookies.values.iter().copied(), "x_data", '_', remaining)?;
            let compatible = collect_canonical_fragments(cookies.values.iter().copied(), "X-Data", '_', remaining)?;
            if !primary.is_empty() && !compatible.is_empty() {
                return Err(PacketPayloadError::Malformed);
            }
            if primary.is_empty() { compatible } else { primary }
        } else {
            collect_canonical_fragments(cookies.values.iter().copied(), &plan.data_key, '_', remaining)?
        };
        append_decoded(&mut payload, &encoded, plan.max_payload_bytes)?;
    }
    Ok(payload)
}

fn collect_canonical_fragments<'a>(
    fields: impl Iterator<Item = (&'a str, Option<&'a [u8]>)>,
    prefix: &str,
    delimiter: char,
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    let mut fragments = Vec::new();
    for (name, value) in fields {
        let Some(index) = name.strip_prefix(prefix).and_then(|name| name.strip_prefix(delimiter)) else {
            continue;
        };
        if index.is_empty()
            || (index.len() > 1 && index.starts_with('0'))
            || !index.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(PacketPayloadError::Malformed);
        }
        let index = index.parse::<usize>().map_err(|_| PacketPayloadError::Malformed)?;
        let value = value.filter(|value| !value.is_empty()).ok_or(PacketPayloadError::Malformed)?;
        fragments.try_reserve(1).map_err(|_| PacketPayloadError::AllocationFailed)?;
        fragments.push((index, value));
    }
    fragments.sort_unstable_by_key(|(index, _)| *index);
    let mut encoded = Vec::new();
    let limit = raw_url_encoded_limit(maximum)?;
    for (expected, (index, value)) in fragments.into_iter().enumerate() {
        if expected != index {
            return Err(PacketPayloadError::Malformed);
        }
        append_encoded(&mut encoded, value, limit)?;
    }
    Ok(encoded)
}

fn collect_indexed_headers(
    headers: &HeaderMap,
    prefix: &str,
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    let mut encoded = Vec::new();
    let encoded_limit = raw_url_encoded_limit(maximum)?;
    for index in 0..=headers.len() {
        let name = indexed_name(prefix, '-', index)?;
        let name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| PacketPayloadError::Malformed)?;
        let Some(value) = headers.get(name) else {
            break;
        };
        if value.is_empty() {
            break;
        }
        append_encoded(&mut encoded, value.as_bytes(), encoded_limit)?;
    }
    Ok(encoded)
}

/// # Errors
///
/// Returns `PacketPayloadError` if validation, state transition, or transport execution fails.
pub fn collect_indexed_cookies(
    headers: &HeaderMap,
    prefix: &str,
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    let cookies = ParsedCookies::from_headers(headers);
    let mut encoded = Vec::new();
    let encoded_limit = raw_url_encoded_limit(maximum)?;
    for index in 0..=cookies.values.len() {
        let name = indexed_name(prefix, '_', index)?;
        let Some(value) = cookies.first(&name) else {
            break;
        };
        append_encoded(&mut encoded, value, encoded_limit)?;
    }
    Ok(encoded)
}

fn indexed_name(prefix: &str, separator: char, index: usize) -> Result<String, PacketPayloadError> {
    let suffix = index.to_string();
    let capacity = prefix
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_add(suffix.len()))
        .ok_or(PacketPayloadError::AllocationFailed)?;
    let mut name = String::new();
    name.try_reserve(capacity)
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    name.push_str(prefix);
    name.push(separator);
    name.push_str(&suffix);
    Ok(name)
}

fn append_encoded(
    output: &mut Vec<u8>,
    bytes: &[u8],
    maximum: usize,
) -> Result<(), PacketPayloadError> {
    let next = output
        .len()
        .checked_add(bytes.len())
        .ok_or(PacketPayloadError::TooLarge)?;
    if next > maximum {
        return Err(PacketPayloadError::TooLarge);
    }
    output
        .try_reserve(bytes.len())
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn append_decoded(
    output: &mut Vec<u8>,
    encoded: &[u8],
    maximum: usize,
) -> Result<(), PacketPayloadError> {
    let remaining = maximum
        .checked_sub(output.len())
        .ok_or(PacketPayloadError::TooLarge)?;
    let decoded = decode_raw_url_base64(encoded, remaining)?;
    output
        .try_reserve(decoded.len())
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    output.extend_from_slice(&decoded);
    Ok(())
}

/// # Errors
///
/// Returns `PacketPayloadError` if validation, state transition, or transport execution fails.
pub fn decode_raw_url_base64(
    encoded: &[u8],
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    if encoded.len() % 4 == 1 {
        return Err(PacketPayloadError::Malformed);
    }
    let decoded_length = encoded
        .len()
        .checked_div(4)
        .and_then(|groups| groups.checked_mul(3))
        .and_then(|length| {
            length.checked_add(match encoded.len() % 4 {
                0 => 0,
                2 => 1,
                3 => 2,
                _ => return None,
            })
        })
        .ok_or(PacketPayloadError::Malformed)?;
    if decoded_length > maximum {
        return Err(PacketPayloadError::TooLarge);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(decoded_length)
        .map_err(|_| PacketPayloadError::AllocationFailed)?;

    let (chunks, remainder) = encoded.as_chunks::<4>();
    for &[c0, c1, c2, c3] in chunks {
        let a = base64_value(c0)?;
        let b = base64_value(c1)?;
        let c = base64_value(c2)?;
        let d = base64_value(c3)?;
        output.push(a << 2 | b >> 4);
        output.push(b << 4 | c >> 2);
        output.push(c << 6 | d);
    }
    match remainder {
        [] => {}
        [a, b] => {
            let a = base64_value(*a)?;
            let b = base64_value(*b)?;
            output.push(a << 2 | b >> 4);
        }
        [a, b, c] => {
            let a = base64_value(*a)?;
            let b = base64_value(*b)?;
            let c = base64_value(*c)?;
            output.push(a << 2 | b >> 4);
            output.push(b << 4 | c >> 2);
        }
        _ => return Err(PacketPayloadError::Malformed),
    }
    Ok(output)
}

fn base64_value(byte: u8) -> Result<u8, PacketPayloadError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(PacketPayloadError::Malformed),
    }
}

fn raw_url_encoded_limit(maximum: usize) -> Result<usize, PacketPayloadError> {
    maximum
        .checked_div(3)
        .and_then(|groups| groups.checked_mul(4))
        .and_then(|length| {
            length.checked_add(match maximum % 3 {
                0 => 0,
                1 => 2,
                _ => 3,
            })
        })
        .ok_or(PacketPayloadError::TooLarge)
}

#[must_use]
pub fn normalize_path(configured: &str) -> String {
    let path = configured
        .split_once('?')
        .map_or(configured, |(path, _)| path);
    let mut normalized = String::new();
    if !path.starts_with('/') {
        normalized.push('/');
    }
    normalized.push_str(path);
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    normalized
}

fn path_part(path: &str, part: usize) -> Option<&str> {
    path.split('/').nth(part)
}

#[must_use]
pub fn query_first_bytes(raw_query: &[u8], wanted: &[u8]) -> Vec<u8> {
    query_values(raw_query, wanted)
        .find_map(|value| percent_decode_query(value).ok())
        .unwrap_or_default()
}

fn query_values<'a>(raw_query: &'a [u8], wanted: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    raw_query.split(|byte| *byte == b'&').filter_map(move |field| {
        if field.is_empty() || field.contains(&b';') {
            return None;
        }
        let separator = field.iter().position(|byte| *byte == b'=');
        let (key, value) = separator
            .and_then(|index| field.split_at_checked(index))
            .map_or((field, &[][..]), |(left, right)| {
                (left, right.get(1..).unwrap_or(&[]))
            });
        let key = percent_decode_query(key).ok()?;
        (key == wanted).then_some(value)
    })
}

fn percent_decode_query(input: &[u8]) -> Result<Vec<u8>, MetadataExtractionError> {
    percent_decode_impl(input, true)
}

/// # Errors
///
/// Returns `MetadataExtractionError` if validation, state transition, or transport execution fails.
pub fn percent_decode(input: &[u8]) -> Result<Vec<u8>, MetadataExtractionError> {
    percent_decode_impl(input, false)
}

fn percent_decode_impl(
    input: &[u8],
    plus_is_space: bool,
) -> Result<Vec<u8>, MetadataExtractionError> {
    let mut output = Vec::new();
    output
        .try_reserve(input.len())
        .map_err(|_| MetadataExtractionError::Malformed)?;
    let mut index = 0_usize;
    while let Some(&byte) = input.get(index) {
        match byte {
            b'%' => {
                let high = input
                    .get(index + 1)
                    .and_then(|value| hex_value(*value))
                    .ok_or(MetadataExtractionError::Malformed)?;
                let low = input
                    .get(index + 2)
                    .and_then(|value| hex_value(*value))
                    .ok_or(MetadataExtractionError::Malformed)?;
                output.push(high << 4 | low);
                index += 3;
            }
            b'+' if plus_is_space => {
                output.push(b' ');
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    Ok(output)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn header_string(value: &HeaderValue) -> Result<String, MetadataExtractionError> {
    std::str::from_utf8(value.as_bytes())
        .map(str::to_owned)
        .map_err(|_| MetadataExtractionError::Malformed)
}

#[must_use]
pub fn trim_ascii_space(mut input: &[u8]) -> &[u8] {
    while let Some((first, rest)) = input.split_first() {
        if first.is_ascii_whitespace() {
            input = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = input.split_last() {
        if last.is_ascii_whitespace() {
            input = rest;
        } else {
            break;
        }
    }
    input
}

fn valid_cookie_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().copied().all(is_token_byte)
}

fn valid_header_prefix(prefix: &str) -> bool {
    !prefix.is_empty() && prefix.as_bytes().iter().copied().all(is_token_byte)
}

const fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9' | b'A'..=b'Z'
            | b'^'..=b'z' | b'|' | b'~'
    )
}

fn effective_payload_limit(plan: &XhttpPlan) -> Result<usize, XhttpApplicationRequestPlanError> {
    let configured = plan.stream_up().max_each_post_bytes().to();
    if configured == 0 {
        return Ok(DEFAULT_MAX_EACH_PACKET_BYTES);
    }
    usize::try_from(configured)
        .map_err(|_| XhttpApplicationRequestPlanError::InvalidPacketPayloadLimit(configured))
}

fn effective_buffered_packet_limit(
    plan: &XhttpPlan,
) -> Result<usize, XhttpApplicationRequestPlanError> {
    let configured = plan.stream_up().max_buffered_posts();
    if configured == 0 {
        return Ok(DEFAULT_MAX_BUFFERED_PACKETS);
    }
    usize::try_from(configured)
        .map_err(|_| XhttpApplicationRequestPlanError::InvalidBufferedPacketLimit(configured))
}

#[must_use]
pub const fn nonempty(value: &str) -> Option<&str> {
    if value.is_empty() { None } else { Some(value) }
}
