// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};

use serde_json::{Map, Value};

use super::invalid;
use crate::json::{JsonObject, field_path};
use crate::ws::{is_protected_header, is_token};
use crate::{ConfigError, MetadataPlacement, XhttpRequestHeaders, XhttpResponseHeaders};

pub(super) fn parse_request_headers(
    settings: &mut JsonObject,
    fields: &Map<String, Value>,
    mode: &str,
) -> Result<XhttpRequestHeaders, ConfigError> {
    let Some(headers) = settings.take_exact("requestHeaders") else {
        return Ok(XhttpRequestHeaders::default());
    };
    let path = settings.field_path("requestHeaders");
    let Value::Object(headers) = headers else {
        return Err(invalid(path, "expected an HTTP header object"));
    };
    let mut seen = HashSet::new();
    let mut ordinary = BTreeMap::new();
    let mut cookies = Vec::new();
    for (name, configured) in headers {
        let path = field_path(&path, &name);
        let canonical = name.to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(is_token)
            || is_protected_header(&name)
            || canonical == "host"
            || !seen.insert(canonical.clone())
        {
            return Err(invalid(&path, "invalid, reserved or duplicate HTTP header"));
        }
        let values = alternatives(configured, &path)?;
        if canonical == "cookie" {
            cookies = values
                .iter()
                .enumerate()
                .map(|(index, group)| {
                    parse_cookie_group(group, fields, mode, &format!("{path}[{index}]"))
                })
                .collect::<Result<_, _>>()?;
        } else {
            if overlaps(fields, MetadataPlacement::Header, &canonical)
                || super::xhttp_placement::overlaps_data_key(
                    fields,
                    mode,
                    true,
                    MetadataPlacement::Header,
                    &canonical,
                )
            {
                return Err(invalid(
                    &path,
                    "request header overlaps XHTTP protocol metadata",
                ));
            }
            ordinary.insert(canonical, values);
        }
    }
    Ok(XhttpRequestHeaders::new(ordinary, cookies))
}

pub(super) fn parse_response_headers(
    settings: &mut JsonObject,
    fields: &Map<String, Value>,
) -> Result<XhttpResponseHeaders, ConfigError> {
    let Some(headers) = settings.take_exact("responseHeaders") else {
        return Ok(XhttpResponseHeaders::default());
    };
    let path = settings.field_path("responseHeaders");
    let Value::Object(headers) = headers else {
        return Err(invalid(path, "expected an HTTP header object"));
    };
    let mut seen = HashSet::new();
    let mut response = BTreeMap::new();
    let sse = fields.get("noSSEHeader").and_then(Value::as_bool) != Some(true);
    for (name, configured) in headers {
        let path = field_path(&path, &name);
        let canonical = name.to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(is_token)
            || is_protected_header(&name)
            || matches!(canonical.as_str(), "host" | "cache-control")
            || (sse && canonical == "content-type")
            || !seen.insert(canonical)
        {
            return Err(invalid(
                &path,
                "invalid, reserved or duplicate HTTP response header",
            ));
        }
        response.insert(name, alternatives(configured, &path)?);
    }
    Ok(XhttpResponseHeaders::new(response))
}

fn alternatives(configured: Value, path: &str) -> Result<Vec<String>, ConfigError> {
    let values = match configured {
        Value::String(_) => vec![configured],
        Value::Array(values) if !values.is_empty() => values,
        _ => {
            return Err(invalid(
                path,
                "expected a string or a nonempty array of strings",
            ));
        }
    };
    values
        .into_iter()
        .map(|value| {
            let Value::String(value) = value else {
                return Err(invalid(path, "expected a string header value"));
            };
            if value.trim_matches([' ', '\t']) != value
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t')
            {
                return Err(invalid(path, "invalid HTTP header value"));
            }
            Ok(value)
        })
        .collect()
}

fn parse_cookie_group(
    group: &str,
    fields: &Map<String, Value>,
    mode: &str,
    path: &str,
) -> Result<BTreeMap<String, String>, ConfigError> {
    let mut pairs = BTreeMap::new();
    for pair in group.split(';') {
        let (name, value) = pair
            .trim_matches([' ', '\t'])
            .split_once('=')
            .ok_or_else(|| invalid(path, "expected a Cookie name=value pair"))?;
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(value);
        if name.is_empty()
            || !name.bytes().all(is_token)
            || value.is_empty()
            || !value.bytes().all(
                |byte| matches!(byte, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e),
            )
        {
            return Err(invalid(path, "invalid Cookie name=value pair"));
        }
        if overlaps(fields, MetadataPlacement::Cookie, name)
            || super::xhttp_placement::overlaps_data_key(
                fields,
                mode,
                true,
                MetadataPlacement::Cookie,
                name,
            )
        {
            return Err(invalid(path, "Cookie key overlaps XHTTP protocol metadata"));
        }
        if pairs.insert(name.to_owned(), value.to_owned()).is_some() {
            return Err(invalid(
                path,
                "duplicate Cookie key in one requirement group",
            ));
        }
    }
    Ok(pairs)
}

fn overlaps(fields: &Map<String, Value>, location: MetadataPlacement, name: &str) -> bool {
    let header = location == MetadataPlacement::Header;
    let placement = if header { "header" } else { "cookie" };
    let same_name = |key: &str| {
        if header {
            key.eq_ignore_ascii_case(name)
        } else {
            key == name
        }
    };
    let (padding_location, padding) = super::xhttp_placement::padding_key(fields);
    (padding_location == location && same_name(padding))
        || [
            ("sessionIDPlacement", "sessionIDKey"),
            ("seqPlacement", "seqKey"),
        ]
        .iter()
        .any(|(channel, key)| {
            fields.get(*channel).and_then(Value::as_str) == Some(placement)
                && fields
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(same_name)
        })
}
