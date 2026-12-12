// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::sync::Arc;

use weneed_config_adapter::{MetadataPlacement, PaddingPlacement};

use crate::xhttp_packet_request::{
    PacketHttpEndpoint, PacketPayloadMutation, PacketRequestBuildError, PacketRequestMutation,
    NativePacketLayout, XhttpStreamRequestPlan,
};

const MAX_QUERY_PARAMETERS: usize = 10_000;
const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";
const RAW_URL_BASE64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// One canonical HTTP header name and all of its field values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketMaterializedHeader {
    name: String,
    values: Vec<Vec<u8>>,
}

impl PacketMaterializedHeader {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }
}

/// Immutable HTTP request parts shared by every retry of one packet.
///
/// This remains transport neutral: a later H1/H2/H3 adapter owns concrete
/// request objects, connection acquisition, and the commit boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketRequestParts {
    method: String,
    absolute_uri: String,
    request_target: String,
    headers: Vec<PacketMaterializedHeader>,
    body: Option<Arc<[u8]>>,
    content_length: u64,
}

impl PacketRequestParts {
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn absolute_uri(&self) -> &str {
        &self.absolute_uri
    }

    #[must_use]
    pub fn request_target(&self) -> &str {
        &self.request_target
    }

    #[must_use]
    pub fn headers(&self) -> &[PacketMaterializedHeader] {
        &self.headers
    }

    #[must_use]
    pub fn body(&self) -> Option<&Arc<[u8]>> {
        self.body.as_ref()
    }

    #[must_use]
    pub const fn content_length(&self) -> u64 {
        self.content_length
    }
}

#[derive(Debug)]
struct MaterializationState {
    path: String,
    raw_query: String,
    headers: HeaderFields,
    body: Option<Arc<[u8]>>,
}

impl MaterializationState {
    fn new(plan: &NativePacketLayout) -> Result<Self, PacketRequestBuildError> {
        let mut headers = HeaderFields::with_capacity(plan.headers().len())?;
        for field in plan.headers() {
            headers.append(field.name(), field.value().to_vec())?;
        }
        Ok(Self {
            path: plan.base_path().to_owned(),
            raw_query: plan.base_query().to_owned(),
            headers,
            body: None,
        })
    }

    fn for_stream(plan: &XhttpStreamRequestPlan) -> Result<Self, PacketRequestBuildError> {
        let mut headers = HeaderFields::with_capacity(plan.headers().len().saturating_add(1))?;
        for field in plan.headers() {
            headers.append(field.name(), field.value().to_vec())?;
        }
        if plan.grpc_content_type() {
            headers.set("Content-Type", b"application/grpc".to_vec())?;
        }
        Ok(Self {
            path: plan.base_path().to_owned(),
            raw_query: plan.base_query().to_owned(),
            headers,
            body: None,
        })
    }

    fn absolute_uri(
        &self,
        endpoint: &PacketHttpEndpoint,
        raw_query: &str,
    ) -> Result<String, PacketRequestBuildError> {
        let escaped_path = escape_path(self.path.as_bytes())?;
        build_absolute_uri(
            endpoint.scheme().as_str(),
            endpoint.authority().as_bytes(),
            &escaped_path,
            raw_query,
        )
    }
}

#[derive(Debug)]
struct HeaderFields {
    fields: Vec<PacketMaterializedHeader>,
}

impl HeaderFields {
    fn with_capacity(capacity: usize) -> Result<Self, PacketRequestBuildError> {
        let mut fields = Vec::new();
        fields
            .try_reserve(capacity)
            .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
        Ok(Self { fields })
    }

    fn append(&mut self, name: &str, value: Vec<u8>) -> Result<(), PacketRequestBuildError> {
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.name.eq_ignore_ascii_case(name))
        {
            field
                .values
                .try_reserve(1)
                .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
            field.values.push(value);
            return Ok(());
        }
        self.fields
            .try_reserve(1)
            .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
        let name = canonical_header_name(name)?;
        let mut values = Vec::new();
        values
            .try_reserve(1)
            .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
        values.push(value);
        self.fields.push(PacketMaterializedHeader { name, values });
        Ok(())
    }

    fn set(&mut self, name: &str, value: Vec<u8>) -> Result<(), PacketRequestBuildError> {
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.name.eq_ignore_ascii_case(name))
        {
            field.values.clear();
            field.values.push(value);
            return Ok(());
        }
        self.append(name, value)
    }

    fn first(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .and_then(|field| field.values.first())
            .map(Vec::as_slice)
    }

    fn finish(mut self) -> Vec<PacketMaterializedHeader> {
        self.fields
            .sort_by(|left, right| left.name.cmp(&right.name));
        self.fields
    }
}

/// # Errors
///
/// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
pub fn materialize_packet_request(
    plan: &NativePacketLayout,
    payload: &Arc<[u8]>,
) -> Result<PacketRequestParts, PacketRequestBuildError> {
    if payload.len() != plan.payload_len() {
        return Err(PacketRequestBuildError::AttemptMismatch);
    }

    let mut state = MaterializationState::new(plan)?;
    for mutation in plan.mutations() {
        match mutation {
            PacketRequestMutation::Payload(payload_mutation) => {
                apply_payload(&mut state, payload_mutation, payload)?;
            }
            PacketRequestMutation::Padding(padding) => {
                apply_padding(&mut state, plan.endpoint(), padding)?;
            }
            PacketRequestMutation::Session(metadata)
            | PacketRequestMutation::Sequence(metadata) => {
                apply_metadata(&mut state, metadata)?;
            }
        }
    }

    let escaped_path = escape_path(state.path.as_bytes())?;
    let request_target = build_request_target(&escaped_path, &state.raw_query)?;
    let absolute_uri = build_absolute_uri(
        plan.endpoint().scheme().as_str(),
        plan.endpoint().authority().as_bytes(),
        &escaped_path,
        &state.raw_query,
    )?;
    let content_length = match &state.body {
        Some(body) => {
            u64::try_from(body.len()).map_err(|_| PacketRequestBuildError::LengthOverflow)?
        }
        None => 0,
    };

    Ok(PacketRequestParts {
        method: plan.method().to_owned(),
        absolute_uri,
        request_target,
        headers: state.headers.finish(),
        body: state.body,
        content_length,
    })
}

/// # Errors
///
/// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
pub fn materialize_stream_request(
    plan: &XhttpStreamRequestPlan,
) -> Result<PacketRequestParts, PacketRequestBuildError> {
    let mut state = MaterializationState::for_stream(plan)?;
    apply_padding(&mut state, plan.endpoint(), plan.padding())?;
    if let Some(session) = plan.session() {
        apply_metadata(&mut state, session)?;
    }

    let escaped_path = escape_path(state.path.as_bytes())?;
    let request_target = build_request_target(&escaped_path, &state.raw_query)?;
    let absolute_uri = build_absolute_uri(
        plan.endpoint().scheme().as_str(),
        plan.endpoint().authority().as_bytes(),
        &escaped_path,
        &state.raw_query,
    )?;
    Ok(PacketRequestParts {
        method: plan.method().to_owned(),
        absolute_uri,
        request_target,
        headers: state.headers.finish(),
        body: None,
        content_length: 0,
    })
}

fn apply_payload(
    state: &mut MaterializationState,
    mutation: &PacketPayloadMutation,
    payload: &Arc<[u8]>,
) -> Result<(), PacketRequestBuildError> {
    match mutation {
        PacketPayloadMutation::Body => {
            state.body = Some(Arc::clone(payload));
        }
        PacketPayloadMutation::HeaderChunks {
            key_prefix,
            encoded_chunk_sizes,
        } => {
            let encoded = raw_url_base64(payload)?;
            apply_encoded_chunks(&encoded, encoded_chunk_sizes, |index, chunk| {
                state
                    .headers
                    .set(&indexed_name(key_prefix, index)?, chunk.as_bytes().to_vec())
            })?;
        }
        PacketPayloadMutation::CookieChunks {
            key_prefix,
            encoded_chunk_sizes,
        } => {
            let encoded = raw_url_base64(payload)?;
            apply_encoded_chunks(&encoded, encoded_chunk_sizes, |index, chunk| {
                add_cookie(
                    &mut state.headers,
                    &indexed_name(key_prefix, index)?,
                    chunk.as_bytes(),
                )
            })?;
        }
    }
    Ok(())
}

fn apply_encoded_chunks<F>(
    encoded: &str,
    sizes: &[usize],
    mut apply: F,
) -> Result<(), PacketRequestBuildError>
where
    F: FnMut(usize, &str) -> Result<(), PacketRequestBuildError>,
{
    let mut offset = 0_usize;
    for (index, size) in sizes.iter().copied().enumerate() {
        if size == 0 {
            return Err(PacketRequestBuildError::InvalidRequestPlan);
        }
        let end = offset
            .checked_add(size)
            .ok_or(PacketRequestBuildError::LengthOverflow)?;
        let chunk = encoded
            .get(offset..end)
            .ok_or(PacketRequestBuildError::InvalidRequestPlan)?;
        apply(index, chunk)?;
        offset = end;
    }
    if offset != encoded.len() {
        return Err(PacketRequestBuildError::InvalidRequestPlan);
    }
    Ok(())
}

fn apply_padding(
    state: &mut MaterializationState,
    endpoint: &PacketHttpEndpoint,
    padding: &crate::xhttp_packet_request::PacketPaddingMutation,
) -> Result<(), PacketRequestBuildError> {
    match padding.placement() {
        PaddingPlacement::Header => state
            .headers
            .set(padding.header(), padding.value().as_bytes().to_vec())?,
        PaddingPlacement::Cookie => add_cookie(
            &mut state.headers,
            padding.key(),
            padding.value().as_bytes(),
        )?,
        PaddingPlacement::Query => {
            set_query_value(
                &mut state.raw_query,
                padding.key().as_bytes(),
                padding.value().as_bytes(),
            )?;
        }
        PaddingPlacement::QueryInHeader => {
            let raw_query = raw_query_pair(padding.key(), padding.value())?;
            let absolute_uri = state.absolute_uri(endpoint, &raw_query)?;
            state
                .headers
                .set(padding.header(), absolute_uri.into_bytes())?;
        }
    }
    Ok(())
}

fn apply_metadata(
    state: &mut MaterializationState,
    metadata: &crate::xhttp_packet_request::PacketMetadataMutation,
) -> Result<(), PacketRequestBuildError> {
    match metadata.placement() {
        MetadataPlacement::Path => {
            let additional = metadata
                .value()
                .len()
                .checked_add(1)
                .ok_or(PacketRequestBuildError::LengthOverflow)?;
            state
                .path
                .try_reserve(additional)
                .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
            if !state.path.ends_with('/') {
                state.path.push('/');
            }
            state.path.push_str(metadata.value());
        }
        MetadataPlacement::Query => set_query_value(
            &mut state.raw_query,
            metadata.key().as_bytes(),
            metadata.value().as_bytes(),
        )?,
        MetadataPlacement::Header => state
            .headers
            .set(metadata.key(), metadata.value().as_bytes().to_vec())?,
        MetadataPlacement::Cookie => add_cookie(
            &mut state.headers,
            metadata.key(),
            metadata.value().as_bytes(),
        )?,
    }
    Ok(())
}

fn indexed_name(prefix: &str, index: usize) -> Result<String, PacketRequestBuildError> {
    let suffix = index.to_string();
    let capacity = prefix
        .len()
        .checked_add(suffix.len())
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    let mut result = String::new();
    result
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    result.push_str(prefix);
    result.push_str(&suffix);
    Ok(result)
}

fn raw_query_pair(key: &str, value: &str) -> Result<String, PacketRequestBuildError> {
    let capacity = key
        .len()
        .checked_add(value.len())
        .and_then(|length| length.checked_add(1))
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    let mut result = String::new();
    result
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    result.push_str(key);
    result.push('=');
    result.push_str(value);
    Ok(result)
}

fn set_query_value(
    raw_query: &mut String,
    key: &[u8],
    value: &[u8],
) -> Result<(), PacketRequestBuildError> {
    let mut values = parse_query(raw_query.as_bytes())?;
    values.insert(key.to_vec(), vec![value.to_vec()]);
    *raw_query = encode_query(&values)?;
    Ok(())
}

fn parse_query(
    raw_query: &[u8],
) -> Result<BTreeMap<Vec<u8>, Vec<Vec<u8>>>, PacketRequestBuildError> {
    let parameter_count = if raw_query.is_empty() {
        0
    } else {
        raw_query.split(|byte| *byte == b'&').count()
    };
    if parameter_count > MAX_QUERY_PARAMETERS {
        return Ok(BTreeMap::new());
    }

    let mut result = BTreeMap::new();
    for field in raw_query.split(|byte| *byte == b'&') {
        if field.is_empty() || field.contains(&b';') {
            continue;
        }
        let (raw_key, raw_value) = split_once(field, b'=');
        let (Some(key), Some(value)) = (
            query_unescape(raw_key)?,
            query_unescape(raw_value.unwrap_or_default())?,
        ) else {
            continue;
        };
        result.entry(key).or_insert_with(Vec::new).push(value);
    }
    Ok(result)
}

fn split_once(input: &[u8], delimiter: u8) -> (&[u8], Option<&[u8]>) {
    input
        .iter()
        .position(|byte| *byte == delimiter)
        .and_then(|index| input.split_at_checked(index))
        .map_or((input, None), |(left, right)| (left, right.get(1..)))
}

fn query_unescape(input: &[u8]) -> Result<Option<Vec<u8>>, PacketRequestBuildError> {
    let mut result = Vec::new();
    result
        .try_reserve(input.len())
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    let mut index = 0_usize;
    while let Some(&byte) = input.get(index) {
        match byte {
            b'%' => {
                let (Some(high), Some(low)) = (input.get(index + 1), input.get(index + 2)) else {
                    return Ok(None);
                };
                let (Some(high), Some(low)) = (hex_value(*high), hex_value(*low)) else {
                    return Ok(None);
                };
                result.push(high << 4 | low);
                index += 3;
            }
            b'+' => {
                result.push(b' ');
                index += 1;
            }
            byte => {
                result.push(byte);
                index += 1;
            }
        }
    }
    Ok(Some(result))
}

fn encode_query(
    values: &BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
) -> Result<String, PacketRequestBuildError> {
    let mut result = String::new();
    for (key, entries) in values {
        let escaped_key = escape_query_component(key)?;
        for value in entries {
            let escaped_value = escape_query_component(value)?;
            let additional = escaped_key
                .len()
                .checked_add(escaped_value.len())
                .and_then(|length| length.checked_add(1))
                .and_then(|length| length.checked_add(usize::from(!result.is_empty())))
                .ok_or(PacketRequestBuildError::LengthOverflow)?;
            result
                .try_reserve(additional)
                .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
            if !result.is_empty() {
                result.push('&');
            }
            result.push_str(&escaped_key);
            result.push('=');
            result.push_str(&escaped_value);
        }
    }
    Ok(result)
}

fn escape_query_component(input: &[u8]) -> Result<String, PacketRequestBuildError> {
    escape_bytes(
        input,
        |byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte),
        true,
    )
}

fn escape_path(input: &[u8]) -> Result<String, PacketRequestBuildError> {
    escape_bytes(
        input,
        |byte| byte.is_ascii_alphanumeric() || b"-_.~/$&+,:;=@".contains(&byte),
        false,
    )
}

fn escape_host(input: &[u8]) -> Result<String, PacketRequestBuildError> {
    escape_bytes(
        input,
        |byte| byte.is_ascii_alphanumeric() || b"!\"$&'()*+,-.:;<=>[]_~".contains(&byte),
        false,
    )
}

fn escape_bytes<F>(
    input: &[u8],
    allowed: F,
    query_spaces: bool,
) -> Result<String, PacketRequestBuildError>
where
    F: Fn(u8) -> bool,
{
    let escaped = input.iter().filter(|byte| !allowed(**byte)).count();
    let capacity = input
        .len()
        .checked_add(
            escaped
                .checked_mul(2)
                .ok_or(PacketRequestBuildError::LengthOverflow)?,
        )
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    let mut result = String::new();
    result
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    for byte in input.iter().copied() {
        if allowed(byte) {
            result.push(char::from(byte));
        } else if query_spaces && byte == b' ' {
            result.push('+');
        } else {
            result.push('%');
            result.push(char::from(
                UPPER_HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'),
            ));
            result.push(char::from(
                UPPER_HEX
                    .get(usize::from(byte & 0x0f))
                    .copied()
                    .unwrap_or(b'0'),
            ));
        }
    }
    Ok(result)
}

fn build_request_target(
    escaped_path: &str,
    raw_query: &str,
) -> Result<String, PacketRequestBuildError> {
    let capacity = escaped_path
        .len()
        .checked_add(raw_query.len())
        .and_then(|length| length.checked_add(usize::from(!raw_query.is_empty())))
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    let mut result = String::new();
    result
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    result.push_str(escaped_path);
    if !raw_query.is_empty() {
        result.push('?');
        result.push_str(raw_query);
    }
    Ok(result)
}

fn build_absolute_uri(
    scheme: &str,
    authority: &[u8],
    escaped_path: &str,
    raw_query: &str,
) -> Result<String, PacketRequestBuildError> {
    let escaped_authority = escape_host(authority)?;
    let target = build_request_target(escaped_path, raw_query)?;
    let capacity = scheme
        .len()
        .checked_add(3)
        .and_then(|length| length.checked_add(escaped_authority.len()))
        .and_then(|length| length.checked_add(target.len()))
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    let mut result = String::new();
    result
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    result.push_str(scheme);
    result.push_str("://");
    result.push_str(&escaped_authority);
    result.push_str(&target);
    Ok(result)
}

fn add_cookie(
    headers: &mut HeaderFields,
    name: &str,
    value: &[u8],
) -> Result<(), PacketRequestBuildError> {
    let sanitized_name = name.replace(['\r', '\n'], "-");
    let sanitized_value: Vec<u8> = value
        .iter()
        .copied()
        .filter(|byte| (0x20..0x7f).contains(byte) && !matches!(byte, b'"' | b';' | b'\\'))
        .collect();
    let quoted = sanitized_value.contains(&b' ') || sanitized_value.contains(&b',');
    let mut cookie_value = Vec::new();
    let existing = headers.first("Cookie").filter(|value| !value.is_empty());
    let capacity = existing
        .map_or(Some(0), |value| value.len().checked_add(2))
        .and_then(|length| length.checked_add(sanitized_name.len()))
        .and_then(|length| length.checked_add(sanitized_value.len()))
        .and_then(|length| length.checked_add(usize::from(quoted) * 2))
        .and_then(|length| length.checked_add(1))
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    cookie_value
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    if let Some(existing) = existing {
        cookie_value.extend_from_slice(existing);
        cookie_value.extend_from_slice(b"; ");
    }
    cookie_value.extend_from_slice(sanitized_name.as_bytes());
    cookie_value.push(b'=');
    if quoted {
        cookie_value.push(b'"');
    }
    cookie_value.extend_from_slice(&sanitized_value);
    if quoted {
        cookie_value.push(b'"');
    }
    headers.set("Cookie", cookie_value)
}

fn canonical_header_name(name: &str) -> Result<String, PacketRequestBuildError> {
    let mut bytes = name.as_bytes().to_vec();
    let mut upper = true;
    for byte in &mut bytes {
        if upper {
            byte.make_ascii_uppercase();
        } else {
            byte.make_ascii_lowercase();
        }
        upper = *byte == b'-';
    }
    String::from_utf8(bytes).map_err(|_| PacketRequestBuildError::InvalidRequestPlan)
}

fn raw_url_base64(input: &[u8]) -> Result<String, PacketRequestBuildError> {
    let output_length = input
        .len()
        .checked_div(3)
        .and_then(|groups| groups.checked_mul(4))
        .and_then(|length| {
            length.checked_add(match input.len() % 3 {
                0 => 0,
                1 => 2,
                _ => 3,
            })
        })
        .ok_or(PacketRequestBuildError::LengthOverflow)?;
    let mut output = Vec::new();
    output
        .try_reserve(output_length)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;

    let b64 = |idx: u8| RAW_URL_BASE64.get(usize::from(idx)).copied().unwrap_or(b'A');
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[c0, c1, c2] in chunks {
        output.push(b64(c0 >> 2));
        output.push(b64((c0 & 0x03) << 4 | c1 >> 4));
        output.push(b64((c1 & 0x0f) << 2 | c2 >> 6));
        output.push(b64(c2 & 0x3f));
    }
    match remainder {
        [] => {}
        [first] => {
            output.push(b64(first >> 2));
            output.push(b64((first & 0x03) << 4));
        }
        [first, second] => {
            output.push(b64(first >> 2));
            output.push(b64((first & 0x03) << 4 | second >> 4));
            output.push(b64((second & 0x0f) << 2));
        }
        _ => return Err(PacketRequestBuildError::InvalidRequestPlan),
    }
    String::from_utf8(output).map_err(|_| PacketRequestBuildError::InvalidRequestPlan)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/xhttp_packet_materialize_tests.rs"]
mod tests;
