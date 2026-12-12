// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Map, Value};

use super::{empty_object, invalid, optional_string, take_object};
use crate::json::JsonObject;
use crate::ws::{is_protected_header, is_token};
use crate::{ConfigError, ConfigWarning, MetadataPlacement, UplinkDataPlacement};

struct Key {
    placement: MetadataPlacement,
    name: String,
    path: String,
}

impl Key {
    fn matches(&self, placement: MetadataPlacement, name: &str) -> bool {
        self.placement == placement
            && if placement == MetadataPlacement::Header {
                self.name.eq_ignore_ascii_case(name)
            } else {
                self.name == name
            }
    }
}

pub(super) fn parse(
    settings: &mut JsonObject,
    fields: &mut Map<String, Value>,
    outbound_headers: &std::collections::BTreeMap<String, Vec<String>>,
    mode: &str,
    inbound: bool,
    shape_outbound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<UplinkDataPlacement>, ConfigError> {
    let mut placement = take_object(settings, "placement")?
        .unwrap_or_else(|| empty_object(settings.field_path("placement")));
    let session = parse_field(&mut placement, fields, true, inbound, warnings)?;
    let sequence = parse_field(&mut placement, fields, false, inbound, warnings)?;
    let uplink = parse_uplink_data(
        &mut placement,
        fields,
        mode,
        inbound,
        shape_outbound,
        warnings,
    )?;
    placement.finish()?;
    if let (Some(session), Some(sequence)) = (&session, &sequence)
        && session.matches(sequence.placement, &sequence.name)
    {
        return Err(invalid(
            &sequence.path,
            "XHTTP session and sequence keys overlap",
        ));
    }
    for key in [session.as_ref(), sequence.as_ref()].into_iter().flatten() {
        validate_names(key, fields, outbound_headers, mode, inbound)?;
    }
    let (channel, key) = padding_key(fields);
    if channel == MetadataPlacement::Header
        && (key.eq_ignore_ascii_case("cookie")
            || key.eq_ignore_ascii_case("host")
            || is_protected_header(key))
    {
        return Err(invalid(
            format!("{}.padding.header", settings.path()),
            "reserved XHTTP padding header",
        ));
    }
    if overlaps_data_key(fields, mode, inbound, channel, key) {
        let field = if channel == MetadataPlacement::Header {
            "header"
        } else {
            "key"
        };
        return Err(invalid(
            format!("{}.padding.{field}", settings.path()),
            "XHTTP padding overlaps a packet data prefix",
        ));
    }
    if !inbound {
        let content_type_reserved =
            mode != "packet-up" && fields.get("noGRPCHeader").and_then(Value::as_bool) != Some(true);
        for (name, values) in outbound_headers {
            let conflict = overlaps_data_key(fields, mode, false, MetadataPlacement::Header, name)
                || (channel == MetadataPlacement::Header && name.eq_ignore_ascii_case(key))
                || (content_type_reserved && name.eq_ignore_ascii_case("content-type"))
                || (name.eq_ignore_ascii_case("cookie")
                    && values.iter().any(|pairs| {
                        pairs.split(';').any(|pair| {
                            pair.split_once('=').is_some_and(|(cname, _)| {
                                overlaps_data_key(
                                    fields,
                                    mode,
                                    false,
                                    MetadataPlacement::Cookie,
                                    cname.trim(),
                                ) || (channel == MetadataPlacement::Cookie
                                    && cname.trim() == key)
                            })
                        })
                    }));
            if conflict {
                return Err(invalid(
                    crate::json::field_path(&settings.field_path("headers"), name),
                    "custom header overlaps XHTTP padding, Content-Type, or packet data prefix",
                ));
            }
        }
    }
    Ok(uplink)
}

fn parse_uplink_data(
    placement: &mut JsonObject,
    fields: &mut Map<String, Value>,
    mode: &str,
    inbound: bool,
    shape_outbound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<UplinkDataPlacement>, ConfigError> {
    let Some(mut uplink) = take_object(placement, "uplinkData")? else {
        return Ok(None);
    };
    let channel = optional_string(&mut uplink, "in")?;
    let selected = channel
        .as_deref()
        .unwrap_or(if inbound { "auto" } else { "body" });
    let parsed = match selected {
        "body" => UplinkDataPlacement::Body,
        "auto" if inbound => UplinkDataPlacement::Auto,
        "header" if mode == "packet-up" && (inbound || shape_outbound) => {
            UplinkDataPlacement::Header
        }
        "cookie" if mode == "packet-up" && (inbound || shape_outbound) => {
            UplinkDataPlacement::Cookie
        }
        "header" | "cookie" => {
            return Err(invalid(
                uplink.field_path("in"),
                "this header or Cookie payload placement requires a supported packet-up path",
            ));
        }
        _ => {
            return Err(invalid(
                uplink.field_path("in"),
                "invalid XHTTP uplink data placement",
            ));
        }
    };
    if let Some(key) = optional_string(&mut uplink, "key")? {
        let path = uplink.field_path("key");
        if selected == "body" {
            warnings.push(ConfigWarning {
                path,
                message: "body uplink placement ignores key".into(),
            });
        } else {
            if key.is_empty()
                || !key.bytes().all(is_token)
                || (matches!(selected, "auto" | "header")
                    && (key.eq_ignore_ascii_case("cookie")
                        || key.eq_ignore_ascii_case("host")
                        || is_protected_header(&key)))
            {
                return Err(invalid(path, "invalid XHTTP packet data prefix"));
            }
            fields.insert("uplinkDataKey".to_owned(), key.into());
        }
    }
    if let Some(value) = uplink.take_exact("chunkBytes") {
        let path = uplink.field_path("chunkBytes");
        if inbound
            || !matches!(
                parsed,
                UplinkDataPlacement::Header | UplinkDataPlacement::Cookie
            )
        {
            return Err(invalid(
                path,
                "chunkBytes applies to outbound header or Cookie payload fragments",
            ));
        }
        let (min, max) = super::xhttp::interval_or_scalar(value, &path, 0)?;
        if min < 64 {
            return Err(invalid(
                &path,
                "chunkBytes must be at least 64 for header or Cookie payloads",
            ));
        }
        if i32::try_from(max).is_err() {
            return Err(invalid(
                path,
                "chunkBytes exceeds the runtime integer limit",
            ));
        }
        fields.insert("uplinkChunkSize".to_owned(), format!("{min}-{max}").into());
    }
    uplink.finish()?;
    if let Some(channel) = &channel {
        fields.insert("uplinkDataPlacement".to_owned(), channel.clone().into());
    }
    Ok(channel.map(|_| parsed))
}

fn parse_field(
    placement: &mut JsonObject,
    fields: &mut Map<String, Value>,
    session: bool,
    inbound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<Key>, ConfigError> {
    use MetadataPlacement::{Cookie, Header, Path, Query};

    let (field, legacy_channel, legacy_key) = if session {
        ("session", "sessionIDPlacement", "sessionIDKey")
    } else {
        ("seq", "seqPlacement", "seqKey")
    };
    let Some(mut object) = take_object(placement, field)? else {
        return Ok(None);
    };
    let channel = optional_string(&mut object, "in")?.unwrap_or_else(|| "path".to_owned());
    let location = match channel.as_str() {
        "path" => Path,
        "query" => Query,
        "header" => Header,
        "cookie" => Cookie,
        _ => {
            return Err(invalid(
                object.field_path("in"),
                "expected path, query, header or cookie",
            ));
        }
    };
    let supplied = optional_string(&mut object, "key")?;
    let path = object.field_path("key");
    if session {
        let table = optional_string(&mut object, "table")?;
        let length_val = object.take_exact("length");
        let table_path = object.field_path("table");
        let length_path = object.field_path("length");
        if (table.is_some() || length_val.is_some()) && inbound {
            let err_path = if table.is_some() { table_path } else { length_path };
            return Err(invalid(
                err_path,
                "placement.session.table and length are outbound-only",
            ));
        }
        if table.is_some() != length_val.is_some() {
            return Err(invalid(
                if table.is_some() { length_path } else { table_path },
                "placement.session.table and length must be configured together",
            ));
        }
        if let (Some(table), Some(length_val)) = (table, length_val) {
            if !is_valid_native_session_table(&table) {
                return Err(invalid(
                    &table_path,
                    "placement.session.table must be a predefined preset or unique URL-safe ASCII charset of at least 2 characters",
                ));
            }
            let (min, max) = super::xhttp::interval_or_scalar(length_val, &length_path, 1)?;
            if min == 0 || max > 128 {
                return Err(invalid(
                    &length_path,
                    "placement.session.length must be in 1..=128",
                ));
            }
            fields.insert("sessionIDTable".to_owned(), table.into());
            fields.insert("sessionIDLength".to_owned(), format!("{min}-{max}").into());
        }
    }
    object.finish()?;
    fields.insert(legacy_channel.to_owned(), channel.into());
    let default = match (location, session) {
        (Path, _) => {
            if supplied.is_some() {
                warnings.push(ConfigWarning {
                    path,
                    message: "path placement ignores key".into(),
                });
            }
            return Ok(None);
        }
        (Header, true) => "X-Session",
        (Header, false) => "X-Seq",
        (Query | Cookie, true) => "x_session",
        (Query | Cookie, false) => "x_seq",
    };
    let name = supplied.unwrap_or_else(|| default.to_owned());
    let legal = !name.is_empty()
        && match location {
            Header | Cookie => name.bytes().all(is_token),
            Query => name.chars().all(|value| {
                !value.is_whitespace() && !value.is_control() && !matches!(value, '&' | '=' | '#')
            }),
            Path => unreachable!("path placement does not have a key"),
        };
    if !legal {
        return Err(invalid(
            &path,
            "invalid XHTTP metadata key for its placement",
        ));
    }
    fields.insert(legacy_key.to_owned(), name.clone().into());
    Ok(Some(Key {
        placement: location,
        name,
        path,
    }))
}

fn is_valid_native_session_table(table: &str) -> bool {
    if matches!(
        table,
        "ALPHABET" | "Alphabet" | "BASE36" | "Base62" | "HEX" | "alphabet" | "base36" | "hex" | "number"
    ) {
        return true;
    }
    if table.len() < 2 || !table.is_ascii() {
        return false;
    }
    let mut seen = [false; 128];
    for byte in table.bytes() {
        if byte.is_ascii_whitespace()
            || byte.is_ascii_control()
            || matches!(byte, b'/' | b'?' | b'#' | b'%' | b';' | b',')
        {
            return false;
        }
        let idx = usize::from(byte);
        let Some(slot) = seen.get_mut(idx) else {
            return false;
        };
        if std::mem::replace(slot, true) {
            return false;
        }
    }
    true
}

fn validate_names(
    key: &Key,
    fields: &Map<String, Value>,
    outbound_headers: &std::collections::BTreeMap<String, Vec<String>>,
    mode: &str,
    inbound: bool,
) -> Result<(), ConfigError> {
    use MetadataPlacement::{Cookie, Header};

    let padding = padding_key(fields);
    if key.matches(padding.0, padding.1) {
        return Err(invalid(&key.path, "XHTTP metadata key overlaps padding"));
    }
    if overlaps_data_key(fields, mode, inbound, key.placement, &key.name) {
        return Err(invalid(
            &key.path,
            "XHTTP metadata key overlaps a packet data prefix",
        ));
    }
    let reserved = key.placement == Header
        && (is_protected_header(&key.name)
            || key.name.eq_ignore_ascii_case("host")
            || key.name.eq_ignore_ascii_case("cookie")
            || (!inbound
                && (key.name.eq_ignore_ascii_case("accept-encoding")
                    || (mode != "packet-up"
                        && fields.get("noGRPCHeader").and_then(Value::as_bool) != Some(true)
                        && key.name.eq_ignore_ascii_case("content-type")))));
    if reserved {
        return Err(invalid(&key.path, "reserved HTTP metadata header"));
    }
    let conflict = outbound_headers.iter().any(|(header, values)| {
        key.matches(Header, header)
            || (key.placement == Cookie
                && header.eq_ignore_ascii_case("cookie")
                && values.iter().any(|pairs| {
                    pairs.split(';').any(|pair| {
                        pair.split_once('=')
                            .is_some_and(|(name, _)| key.matches(Cookie, name.trim()))
                    })
                }))
    });
    if conflict {
        return Err(invalid(
            &key.path,
            "XHTTP metadata key overlaps a custom header or cookie",
        ));
    }
    Ok(())
}

pub(super) fn padding_key(fields: &Map<String, Value>) -> (MetadataPlacement, &str) {
    use MetadataPlacement::{Cookie, Header, Query};

    let value = |field: &str| fields.get(field).and_then(Value::as_str);
    if fields.get("xPaddingObfsMode").and_then(Value::as_bool) != Some(true) {
        return (Header, "Referer");
    }
    let key = value("xPaddingKey").unwrap_or("x_padding");
    match value("xPaddingPlacement").unwrap_or("queryInHeader") {
        "query" => (Query, key),
        "cookie" => (Cookie, key),
        _ => (Header, value("xPaddingHeader").unwrap_or("X-Padding")),
    }
}

pub(super) fn overlaps_data_key(
    fields: &Map<String, Value>,
    mode: &str,
    inbound: bool,
    channel: MetadataPlacement,
    name: &str,
) -> bool {
    use MetadataPlacement::{Cookie, Header};

    if !matches!(mode, "packet-up" | "auto") {
        return false;
    }
    let placement = fields
        .get("uplinkDataPlacement")
        .and_then(Value::as_str)
        .unwrap_or(if inbound { "auto" } else { "body" });
    let key = fields.get("uplinkDataKey").and_then(Value::as_str);
    match channel {
        Header if matches!(placement, "auto" | "header") => {
            let name = name.to_ascii_lowercase();
            let prefix = key.unwrap_or("X-Data").to_ascii_lowercase();
            is_data_key(&name, &prefix, '-')
        }
        Cookie if matches!(placement, "auto" | "cookie") => {
            is_data_key(name, key.unwrap_or("x_data"), '_')
                || (placement == "auto" && key.is_none() && is_data_key(name, "X-Data", '_'))
        }
        _ => false,
    }
}

fn is_data_key(name: &str, prefix: &str, delimiter: char) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.is_empty()
            || suffix.strip_prefix(delimiter).is_some_and(|index| {
                !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}
