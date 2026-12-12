// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use serde_json::Value;

use crate::json::{JsonObject, field_path};
use crate::ws::is_token;
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

pub(crate) const H1_MAX_LINE_BYTES: usize = 8192;
pub(crate) const H1_WARN_LINE_BYTES: usize = 4096;
pub(crate) const H1_MAX_TOTAL_BYTES: usize = 32_768;
pub(crate) const H1_MAX_HEADER_COUNT: usize = 64;

const COMMON_FORBIDDEN_HEADERS_CI: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "content-length",
    "upgrade",
];

pub(crate) const WS_HANDSHAKE_FORBIDDEN_HEADERS_CI: &[&str] = &[
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-accept",
    "sec-websocket-extensions",
];

/// HTTP header map entry preserving declared casing and declaration value order.
pub type H1HeaderEntry = (String, Vec<String>);

/// Validated `transport.settings.header` HTTP request framing plan (`transport.type: "tcp"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpHttpHeaderRequest {
    version: String,
    method: String,
    paths: Vec<String>,
    hosts: Vec<String>,
    headers: Vec<H1HeaderEntry>,
}

impl Default for TcpHttpHeaderRequest {
    fn default() -> Self {
        Self {
            version: "1.1".to_owned(),
            method: "GET".to_owned(),
            paths: vec!["/".to_owned()],
            hosts: Vec::new(),
            headers: Vec::new(),
        }
    }
}

impl TcpHttpHeaderRequest {
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    #[must_use]
    pub fn headers(&self) -> &[H1HeaderEntry] {
        &self.headers
    }
}

/// Validated `transport.settings.header` HTTP response framing plan (`transport.type: "tcp"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpHttpHeaderResponse {
    version: String,
    status: u16,
    status_text: String,
    reason: String,
    headers: Vec<H1HeaderEntry>,
}

impl Default for TcpHttpHeaderResponse {
    fn default() -> Self {
        Self {
            version: "1.1".to_owned(),
            status: 200,
            status_text: "200".to_owned(),
            reason: "OK".to_owned(),
            headers: Vec::new(),
        }
    }
}

impl TcpHttpHeaderResponse {
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    #[must_use]
    pub fn status_text(&self) -> &str {
        &self.status_text
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    #[must_use]
    pub fn headers(&self) -> &[H1HeaderEntry] {
        &self.headers
    }
}

/// Validated `transport.type: "tcp"` legacy HTTP header obfuscation plan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TcpHttpHeaderPlan {
    request: TcpHttpHeaderRequest,
    response: TcpHttpHeaderResponse,
}

impl TcpHttpHeaderPlan {
    #[must_use]
    pub const fn request(&self) -> &TcpHttpHeaderRequest {
        &self.request
    }

    #[must_use]
    pub const fn response(&self) -> &TcpHttpHeaderResponse {
        &self.response
    }
}

fn invalid(path: impl Into<String>, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

fn wrong_type(path: impl Into<String>, expected: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::WrongType { expected })
}

fn optional_string(object: &mut JsonObject, field: &str) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(Value::Null) => Err(invalid(path, "null is not a native configuration value")),
        Some(_) => Err(wrong_type(path, "string")),
    }
}

fn take_object(object: &mut JsonObject, field: &str) -> Result<Option<JsonObject>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::Object(map)) => JsonObject::from_value(Value::Object(map), path).map(Some),
        Some(Value::Null) => Err(invalid(path, "null is not a native configuration value")),
        Some(_) => Err(wrong_type(path, "object")),
    }
}

pub(crate) fn is_valid_h1_header_value(value: &str) -> bool {
    value.trim_matches([' ', '\t']) == value
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
}

pub(crate) fn is_common_forbidden_header_ci(lower_key: &str) -> bool {
    COMMON_FORBIDDEN_HEADERS_CI.contains(&lower_key)
}

/// Validates and parses a native HTTP header map (`map<string, string | string[]>`)
/// following top-level universal constraint (3) (`NATIVE_JSON_CONFIGURATION_PLAN_CN.md`).
pub(crate) fn parse_native_header_map(
    value: Value,
    path: &str,
    extra_forbidden_ci: &[&str],
    forbid_sec_ws_protocol: bool,
) -> Result<Vec<H1HeaderEntry>, ConfigError> {
    let Value::Object(values) = value else {
        return Err(invalid(path, "expected a header object"));
    };
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for (key, value) in values {
        let entry_path = field_path(path, &key);
        let lower = key.to_ascii_lowercase();
        if key.is_empty()
            || !key.bytes().all(is_token)
            || is_common_forbidden_header_ci(&lower)
            || extra_forbidden_ci.contains(&lower.as_str())
            || (forbid_sec_ws_protocol && lower == "sec-websocket-protocol")
            || !seen.insert(lower)
        {
            return Err(invalid(
                entry_path,
                "invalid, reserved or duplicate HTTP header",
            ));
        }
        let items = match value {
            Value::String(v) => vec![v],
            Value::Array(items) => {
                if items.is_empty() {
                    return Err(invalid(entry_path, "header array must not be empty"));
                }
                let mut parsed = Vec::with_capacity(items.len());
                for (idx, item) in items.into_iter().enumerate() {
                    let item_path = format!("{entry_path}[{idx}]");
                    match item {
                        Value::String(v) => parsed.push(v),
                        _ => return Err(wrong_type(item_path, "string")),
                    }
                }
                parsed
            }
            Value::Null => {
                return Err(invalid(
                    entry_path,
                    "null is not a native configuration value",
                ));
            }
            _ => return Err(wrong_type(entry_path, "string or string[]")),
        };
        for (idx, item) in items.iter().enumerate() {
            if !is_valid_h1_header_value(item) {
                return Err(invalid(
                    format!("{entry_path}[{idx}]"),
                    "invalid HTTP header value",
                ));
            }
        }
        out.push((key, items));
    }
    Ok(out)
}

/// Validates HTTP/1.1 wire header budget:
/// - `header_line_lens.len() <= 64`
/// - single line `<= 8192 B` (warning if `> 4096 B`)
/// - total head bytes (`start + sum(headers) + "\r\n".len()`) `<= 32768 B`
pub(crate) fn validate_h1_wire_budget(
    path: &str,
    start_line_len: usize,
    header_line_lens: &[usize],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    validate_h1_wire_budget_ex(path, start_line_len, header_line_lens, false, warnings)
}

pub(crate) fn validate_h1_wire_budget_ex(
    path: &str,
    start_line_len: usize,
    header_line_lens: &[usize],
    extra_over_4096: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if header_line_lens.len() > H1_MAX_HEADER_COUNT {
        return Err(invalid(
            path,
            "HTTP/1.1 handshake exceeds 64 header lines",
        ));
    }
    if start_line_len > H1_MAX_LINE_BYTES
        || header_line_lens.iter().any(|&len| len > H1_MAX_LINE_BYTES)
    {
        return Err(invalid(
            path,
            "HTTP/1.1 handshake single line exceeds 8192 bytes",
        ));
    }
    let mut total = start_line_len
        .checked_add(2)
        .ok_or_else(|| invalid(path, "HTTP/1.1 handshake byte length overflow"))?;
    for &len in header_line_lens {
        total = total
            .checked_add(len)
            .ok_or_else(|| invalid(path, "HTTP/1.1 handshake byte length overflow"))?;
    }
    if total > H1_MAX_TOTAL_BYTES {
        return Err(invalid(
            path,
            "HTTP/1.1 handshake exceeds 32768 total header bytes",
        ));
    }
    if extra_over_4096
        || start_line_len > H1_WARN_LINE_BYTES
        || header_line_lens.iter().any(|&len| len > H1_WARN_LINE_BYTES)
    {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: "HTTP/1.1 handshake line exceeds 4096 bytes and may exceed edge CDN or Shoes MAX_LINE (4096) limits".into(),
        });
    }
    Ok(())
}

pub(crate) fn flatten_headers(entries: &[H1HeaderEntry]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, values) in entries {
        for value in values {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

pub(crate) fn header_line_wire_len(name: &str, value: &str) -> usize {
    name.len() + 2 + value.len() + 2
}

pub(crate) fn parse_nonempty_dedup_string_list(
    value: Value,
    path: &str,
) -> Result<Vec<String>, ConfigError> {
    let raw = match value {
        Value::String(s) => vec![s],
        Value::Array(items) => {
            if items.is_empty() {
                return Err(invalid(path, "array must not be empty"));
            }
            let mut list = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                match item {
                    Value::String(s) => list.push(s),
                    _ => return Err(wrong_type(item_path, "string")),
                }
            }
            list
        }
        Value::Null => return Err(invalid(path, "null is not a native configuration value")),
        _ => return Err(wrong_type(path, "string or string[]")),
    };
    Ok(raw)
}

pub(crate) fn parse_tcp_header(
    settings: &mut JsonObject,
    inbound: bool,
    authority: Option<&str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<TcpHttpHeaderPlan>, ConfigError> {
    let Some(mut header) = take_object(settings, "header")? else {
        return Ok(None);
    };
    let kind_path = header.field_path("type");
    let kind = optional_string(&mut header, "type")?
        .ok_or_else(|| {
            ConfigError::new(
                &kind_path,
                ConfigErrorKind::MissingField {
                    field: "type".to_owned(),
                },
            )
        })?;
    match kind.as_str() {
        "none" => {
            header.finish()?;
            Ok(None)
        }
        "http" => {
            let header_path = header.path().to_owned();
            let request = parse_request(&mut header, inbound, authority, warnings)?;
            let response = parse_response(&mut header, inbound, warnings)?;
            header.finish()?;
            let _ = header_path;
            Ok(Some(TcpHttpHeaderPlan { request, response }))
        }
        _ => Err(invalid(
            kind_path,
            "supported tcp header types are \"none\" and \"http\"",
        )),
    }
}

fn parse_request(
    header: &mut JsonObject,
    inbound: bool,
    authority: Option<&str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<TcpHttpHeaderRequest, ConfigError> {
    let req_path = header.field_path("request");
    let Some(mut req) = take_object(header, "request")? else {
        let mut default = TcpHttpHeaderRequest::default();
        if !inbound && let Some(auth) = authority {
            default.hosts = vec![auth.to_owned()];
        }
        return Ok(default);
    };

    let version_path = req.field_path("version");
    let version = optional_string(&mut req, "version")?.unwrap_or_else(|| "1.1".to_owned());
    if !matches!(version.as_str(), "1.0" | "1.1") {
        return Err(invalid(
            version_path,
            "HTTP request version must be \"1.0\" or \"1.1\"",
        ));
    }

    let method_path = req.field_path("method");
    let method = optional_string(&mut req, "method")?.unwrap_or_else(|| "GET".to_owned());
    if method.is_empty() || !method.bytes().all(is_token) {
        return Err(invalid(
            method_path,
            "HTTP request method must be a valid RFC 9110 token",
        ));
    }

    let path_field = req.field_path("path");
    let paths = if let Some(val) = req.take_exact("path") {
        let raw = parse_nonempty_dedup_string_list(val, &path_field)?;
        let mut seen = HashSet::new();
        let mut normalized = Vec::with_capacity(raw.len());
        for (idx, p) in raw.into_iter().enumerate() {
            let item_path = format!("{path_field}[{idx}]");
            if !p.starts_with('/')
                || p.contains('#')
                || !p.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(invalid(
                    item_path,
                    "TCP HTTP path must start with '/' and be ASCII printable without fragments",
                ));
            }
            if !seen.insert(p.clone()) {
                return Err(invalid(item_path, "duplicate path in TCP HTTP header"));
            }
            normalized.push(p);
        }
        normalized
    } else {
        vec!["/".to_owned()]
    };

    let host_field = req.field_path("host");
    let hosts = if let Some(val) = req.take_exact("host") {
        let raw = parse_nonempty_dedup_string_list(val, &host_field)?;
        let mut seen = HashSet::new();
        let mut normalized = Vec::with_capacity(raw.len());
        for (idx, h) in raw.into_iter().enumerate() {
            let item_path = format!("{host_field}[{idx}]");
            let norm = crate::native::transport::normalize_authority(&h, &item_path)?;
            if !seen.insert(norm.to_ascii_lowercase()) {
                return Err(invalid(item_path, "duplicate host in TCP HTTP header"));
            }
            normalized.push(norm);
        }
        normalized
    } else if !inbound {
        authority.map_or_else(Vec::new, |a| vec![a.to_owned()])
    } else {
        Vec::new()
    };

    let headers_path = req.field_path("headers");
    let headers = match req.take_exact("headers") {
        None => Vec::new(),
        Some(val) => parse_native_header_map(val, &headers_path, &[], false)?,
    };

    req.finish()?;

    validate_request_wire_budget(
        &req_path,
        &RequestWireParts {
            method: &method,
            version: &version,
            paths: &paths,
            hosts: &hosts,
            headers: &headers,
        },
        inbound,
        warnings,
    )?;

    Ok(TcpHttpHeaderRequest {
        version,
        method,
        paths,
        hosts,
        headers,
    })
}

struct RequestWireParts<'a> {
    method: &'a str,
    version: &'a str,
    paths: &'a [String],
    hosts: &'a [String],
    headers: &'a [H1HeaderEntry],
}

fn validate_request_wire_budget(
    path: &str,
    parts: &RequestWireParts<'_>,
    inbound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let RequestWireParts {
        method,
        version,
        paths,
        hosts,
        headers,
    } = *parts;
    let mut over_4096 = false;
    let fixed_start = method.len() + 1 + 1 + 5 + version.len() + 2; // "<method> <path> HTTP/<ver>\r\n"
    let mut min_start = usize::MAX;
    for p in paths {
        let line_len = fixed_start + p.len();
        if line_len > H1_MAX_LINE_BYTES {
            return Err(invalid(
                path,
                "HTTP/1.1 request line exceeds 8192 bytes",
            ));
        }
        min_start = min_start.min(line_len);
        over_4096 |= line_len > H1_WARN_LINE_BYTES;
    }
    let mut min_host_len = 0usize;
    if !hosts.is_empty() {
        min_host_len = usize::MAX;
        for h in hosts {
            let line_len = header_line_wire_len("Host", h);
            if line_len > H1_MAX_LINE_BYTES {
                return Err(invalid(path, "HTTP/1.1 Host header exceeds 8192 bytes"));
            }
            min_host_len = min_host_len.min(line_len);
            over_4096 |= line_len > H1_WARN_LINE_BYTES;
        }
    }
    let mut header_lens = Vec::new();
    if min_host_len > 0 {
        header_lens.push(min_host_len);
    }
    header_lens.push(header_line_wire_len("Connection", "keep-alive"));
    for (name, vals) in headers {
        if inbound {
            let mut min_val = usize::MAX;
            for v in vals {
                let len = header_line_wire_len(name, v);
                if len > H1_MAX_LINE_BYTES {
                    return Err(invalid(
                        path,
                        "HTTP/1.1 header line exceeds 8192 bytes",
                    ));
                }
                over_4096 |= len > H1_WARN_LINE_BYTES;
                min_val = min_val.min(len);
            }
            header_lens.push(min_val);
        } else {
            for v in vals {
                let len = header_line_wire_len(name, v);
                if len > H1_MAX_LINE_BYTES {
                    return Err(invalid(
                        path,
                        "HTTP/1.1 header line exceeds 8192 bytes",
                    ));
                }
                over_4096 |= len > H1_WARN_LINE_BYTES;
                header_lens.push(len);
            }
        }
    }
    validate_h1_wire_budget_ex(path, min_start, &header_lens, over_4096, warnings)
}

fn parse_response(
    header: &mut JsonObject,
    inbound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<TcpHttpHeaderResponse, ConfigError> {
    let resp_path = header.field_path("response");
    let Some(mut resp) = take_object(header, "response")? else {
        return Ok(TcpHttpHeaderResponse::default());
    };

    let version_path = resp.field_path("version");
    let version = optional_string(&mut resp, "version")?.unwrap_or_else(|| "1.1".to_owned());
    if !matches!(version.as_str(), "1.0" | "1.1") {
        return Err(invalid(
            version_path,
            "HTTP response version must be \"1.0\" or \"1.1\"",
        ));
    }

    let status_path = resp.field_path("status");
    let status_text = optional_string(&mut resp, "status")?.unwrap_or_else(|| "200".to_owned());
    let status = if status_text.len() == 3 && status_text.bytes().all(|b| b.is_ascii_digit()) {
        status_text
            .parse::<u16>()
            .ok()
            .filter(|&code| (100..=599).contains(&code))
            .ok_or_else(|| invalid(&status_path, "HTTP response status must be in 100..=599"))?
    } else {
        return Err(invalid(
            &status_path,
            "HTTP response status must be a 3-digit string in 100..=599",
        ));
    };

    let reason_path = resp.field_path("reason");
    let reason = optional_string(&mut resp, "reason")?.unwrap_or_else(|| "OK".to_owned());
    if reason.len() > 512
        || !reason
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
    {
        return Err(invalid(
            reason_path,
            "HTTP response reason must be bounded printable ASCII",
        ));
    }

    let headers_path = resp.field_path("headers");
    let headers = match resp.take_exact("headers") {
        None => Vec::new(),
        Some(val) => parse_native_header_map(val, &headers_path, &[], false)?,
    };

    resp.finish()?;

    // HTTP/<ver> <status> <reason>\r\n
    let start_line_len = 5 + version.len() + 1 + status_text.len() + 1 + reason.len() + 2;
    let mut header_lens = vec![
        header_line_wire_len("Connection", "keep-alive"),
        header_line_wire_len("Transfer-Encoding", "chunked"),
    ];
    let mut over_4096 = false;
    for (name, vals) in &headers {
        if inbound {
            for v in vals {
                let len = header_line_wire_len(name, v);
                if len > H1_MAX_LINE_BYTES {
                    return Err(invalid(
                        &resp_path,
                        "HTTP/1.1 response header line exceeds 8192 bytes",
                    ));
                }
                over_4096 |= len > H1_WARN_LINE_BYTES;
                header_lens.push(len);
            }
        } else {
            let mut min_val = usize::MAX;
            for v in vals {
                let len = header_line_wire_len(name, v);
                if len > H1_MAX_LINE_BYTES {
                    return Err(invalid(
                        &resp_path,
                        "HTTP/1.1 response header line exceeds 8192 bytes",
                    ));
                }
                over_4096 |= len > H1_WARN_LINE_BYTES;
                min_val = min_val.min(len);
            }
            header_lens.push(min_val);
        }
    }
    validate_h1_wire_budget_ex(&resp_path, start_line_len, &header_lens, over_4096, warnings)?;

    Ok(TcpHttpHeaderResponse {
        version,
        status,
        status_text,
        reason,
        headers,
    })
}
