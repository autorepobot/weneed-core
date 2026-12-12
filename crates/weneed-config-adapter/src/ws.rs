// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use crate::json::{JsonObject, field_path};
use crate::tcp_header::{
    H1HeaderEntry, WS_HANDSHAKE_FORBIDDEN_HEADERS_CI, flatten_headers, header_line_wire_len,
    is_common_forbidden_header_ci, parse_native_header_map, parse_nonempty_dedup_string_list,
    validate_h1_wire_budget, validate_h1_wire_budget_ex,
};
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

/// Maximum configured WS early-data payload, before base64url encoding.
pub const WS_MAX_EARLY_DATA: u32 = 16 * 1024;
const MAX_TARGET_BYTES: usize = 8 * 1024;

/// Validated HTTP/1.1 WebSocket settings, independent of TLS identity and routing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WsPlan {
    path: String,
    url_path: String,
    query: Option<String>,
    host: Option<String>,
    headers: BTreeMap<String, String>,
    heartbeat_period: u32,
    max_early_data: u32,
    is_native: bool,
    hosts: Vec<String>,
    ordered_headers: Vec<(String, String)>,
    request_headers: Vec<H1HeaderEntry>,
    response_headers: Vec<(String, String)>,
    literal_subprotocols: Vec<String>,
    early_data_header: Option<String>,
    heartbeat_empty_frame: bool,
}

impl WsPlan {
    /// Origin-form request target, including any query after removing `ed`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Decoded URL path used by the listener, without the query.
    #[must_use]
    pub fn url_path(&self) -> &str {
        &self.url_path
    }

    /// A nonempty configured query additionally constrains listener requests.
    /// An absent or empty query leaves the request query unconstrained.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Optional HTTP Host override; this never replaces the TLS server name.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Ordinary headers, excluding Host and protected Upgrade/framing fields.
    #[must_use]
    pub const fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Seconds between periodic empty Ping frames; zero disables heartbeat.
    #[must_use]
    pub const fn heartbeat_period(&self) -> u32 {
        self.heartbeat_period
    }

    /// Initial business bytes carried in `Sec-WebSocket-Protocol`, not TLS 0-RTT.
    #[must_use]
    pub const fn max_early_data(&self) -> u32 {
        self.max_early_data
    }

    /// Whether this plan originated from native JSON configuration.
    #[must_use]
    pub const fn is_native(&self) -> bool {
        self.is_native
    }

    /// Native multi-host allowlist (inbound) or derived authority (outbound).
    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    /// Native ordered outbound custom headers preserving casing and array order.
    #[must_use]
    pub fn ordered_headers(&self) -> &[(String, String)] {
        &self.ordered_headers
    }

    /// Native inbound required headers (name -> OR candidate values).
    #[must_use]
    pub fn request_headers(&self) -> &[H1HeaderEntry] {
        &self.request_headers
    }

    /// Native inbound extra 101 response headers preserving casing and order.
    #[must_use]
    pub fn response_headers(&self) -> &[(String, String)] {
        &self.response_headers
    }

    /// Native inbound literal `Sec-WebSocket-Protocol` tokens for RFC 6455 negotiation.
    #[must_use]
    pub fn literal_subprotocols(&self) -> &[String] {
        &self.literal_subprotocols
    }

    /// Native early-data header name (`None` selects URL path-suffix base64url mode).
    #[must_use]
    pub fn early_data_header(&self) -> Option<&str> {
        self.early_data_header.as_deref()
    }

    /// Native `heartbeatType: "emptyFrame"` selects zero-byte Binary data frames.
    #[must_use]
    pub const fn heartbeat_empty_frame(&self) -> bool {
        self.heartbeat_empty_frame
    }
}

impl WsPlan {
    #[allow(
        clippy::too_many_lines,
        reason = "native WebSocket transport parser validates path, host, headers, early data, and heartbeat rules cohesively"
    )]
    pub(crate) fn from_native(
        mut settings: JsonObject,
        inbound: bool,
        authority: Option<&str>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let source = settings.path().to_owned();
        let path_field = settings.field_path("path");
        let raw_path = match settings.take_exact("path") {
            None => "/".to_owned(),
            Some(Value::String(s)) => s,
            Some(Value::Null) => {
                return Err(invalid(
                    path_field,
                    "null is not a native configuration value",
                ));
            }
            Some(_) => return Err(wrong_type(path_field, "string")),
        };
        if !raw_path.starts_with('/')
            || raw_path.len() > MAX_TARGET_BYTES
            || raw_path.starts_with("//")
            || raw_path.contains("://")
            || raw_path.contains('#')
            || raw_path.bytes().any(|b| !(0x21..=0x7e).contains(&b))
        {
            return Err(invalid(
                path_field,
                "WS path must be a bounded origin-form path starting with '/' without fragments or whitespace",
            ));
        }
        let (path_only, query_opt) = raw_path
            .split_once('?')
            .map_or((raw_path.as_str(), None), |(p, q)| (p, Some(q)));
        let url_path = String::from_utf8(decode_component(path_only, false, &path_field)?)
            .map_err(|_| invalid(path_field.clone(), "WS URL path must decode as UTF-8"))?;
        if url_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(invalid(
                path_field.clone(),
                "WS URL path contains an encoded control character",
            ));
        }
        let query = query_opt.filter(|q| !q.is_empty()).map(str::to_owned);

        let host_field = settings.field_path("host");
        let hosts = match settings.take_exact("host") {
            None => {
                if inbound {
                    Vec::new()
                } else {
                    authority.map_or_else(Vec::new, |a| vec![a.to_owned()])
                }
            }
            Some(Value::String(s)) => vec![crate::native::transport::normalize_authority(&s, &host_field)?],
            Some(val) if inbound => {
                let raw = parse_nonempty_dedup_string_list(val, &host_field)?;
                let mut seen = HashSet::new();
                let mut out = Vec::with_capacity(raw.len());
                for (idx, h) in raw.into_iter().enumerate() {
                    let ipath = format!("{host_field}[{idx}]");
                    let norm = crate::native::transport::normalize_authority(&h, &ipath)?;
                    if !seen.insert(norm.to_ascii_lowercase()) {
                        return Err(invalid(ipath, "duplicate host in WS host array"));
                    }
                    out.push(norm);
                }
                out
            }
            Some(Value::Null) => {
                return Err(invalid(
                    host_field,
                    "null is not a native configuration value",
                ));
            }
            Some(_) => return Err(wrong_type(host_field, "string")),
        };
        let host = if hosts.len() == 1 {
            hosts.first().cloned()
        } else {
            None
        };

        let mut ordered_headers = Vec::new();
        let mut request_headers = Vec::new();
        let mut response_headers = Vec::new();
        let mut literal_subprotocols = Vec::new();

        if inbound {
            let req_path = settings.field_path("requestHeaders");
            if let Some(val) = settings.take_exact("requestHeaders") {
                let parsed = parse_native_header_map(
                    val,
                    &req_path,
                    WS_HANDSHAKE_FORBIDDEN_HEADERS_CI,
                    false,
                )?;
                for (name, vals) in parsed {
                    if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                        let mut seen = HashSet::new();
                        let entry_path = field_path(&req_path, &name);
                        for (idx, tok) in vals.iter().enumerate() {
                            if tok.is_empty() || !tok.bytes().all(is_token) {
                                return Err(invalid(
                                    format!("{entry_path}[{idx}]"),
                                    "Sec-WebSocket-Protocol subprotocol must be a single RFC 6455 token",
                                ));
                            }
                            if !seen.insert(tok.clone()) {
                                return Err(invalid(
                                    format!("{entry_path}[{idx}]"),
                                    "duplicate Sec-WebSocket-Protocol token",
                                ));
                            }
                        }
                        literal_subprotocols = vals;
                    } else {
                        request_headers.push((name, vals));
                    }
                }
            }
            let resp_path = settings.field_path("responseHeaders");
            if let Some(val) = settings.take_exact("responseHeaders") {
                let parsed = parse_native_header_map(
                    val,
                    &resp_path,
                    WS_HANDSHAKE_FORBIDDEN_HEADERS_CI,
                    true,
                )?;
                response_headers = flatten_headers(&parsed);
            }
        } else {
            let hdr_path = settings.field_path("headers");
            if let Some(val) = settings.take_exact("headers") {
                let parsed = parse_native_header_map(
                    val,
                    &hdr_path,
                    WS_HANDSHAKE_FORBIDDEN_HEADERS_CI,
                    false,
                )?;
                ordered_headers = flatten_headers(&parsed);
            }
        }

        let explicit_early = super_number(&mut settings, "maxEarlyDataBytes")?;
        let ed_limit_path = settings.field_path("maxEarlyDataBytes");
        if let Some(v) = explicit_early
            && v > u64::from(WS_MAX_EARLY_DATA)
        {
            return Err(invalid(
                ed_limit_path,
                "WebSocket early data exceeds the runtime limit",
            ));
        }

        let ed_header_path = settings.field_path("earlyDataHeaderName");
        let raw_ed_header = match settings.take_exact("earlyDataHeaderName") {
            None => None,
            Some(Value::String(s)) => Some(s),
            Some(Value::Null) => {
                return Err(invalid(
                    ed_header_path,
                    "null is not a native configuration value",
                ));
            }
            Some(_) => return Err(wrong_type(ed_header_path, "string")),
        };
        if let Some(hdr) = raw_ed_header.as_deref()
            && !hdr.is_empty()
        {
            let lower = hdr.to_ascii_lowercase();
            if !hdr.bytes().all(is_token)
                || is_common_forbidden_header_ci(&lower)
                || WS_HANDSHAKE_FORBIDDEN_HEADERS_CI.contains(&lower.as_str())
            {
                return Err(invalid(
                    ed_header_path.clone(),
                    "earlyDataHeaderName must be a valid non-reserved HTTP token",
                ));
            }
        }

        let mut max_early_data = explicit_early
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(if inbound { 2048 } else { 0 });

        if !literal_subprotocols.is_empty() {
            let eff_ed_hdr = raw_ed_header
                .as_deref()
                .unwrap_or("Sec-WebSocket-Protocol");
            if eff_ed_hdr.eq_ignore_ascii_case("sec-websocket-protocol") {
                if explicit_early.is_some_and(|v| v > 0) {
                    return Err(invalid(
                        ed_limit_path,
                        "literal Sec-WebSocket-Protocol in requestHeaders conflicts with nonzero maxEarlyDataBytes",
                    ));
                }
                max_early_data = 0;
            }
        }

        let early_data_header = if max_early_data == 0 {
            if raw_ed_header.is_some() {
                warnings.push(ConfigWarning {
                    path: ed_header_path,
                    message: "earlyDataHeaderName has no effect while maxEarlyDataBytes is 0"
                        .into(),
                });
            }
            None
        } else if raw_ed_header.as_deref() == Some("") {
            if raw_path.contains('?') {
                return Err(invalid(
                    path_field,
                    "WS URL path-suffix early data cannot be used with query parameters in path",
                ));
            }
            None
        } else {
            let hdr_name = raw_ed_header
                .unwrap_or_else(|| "Sec-WebSocket-Protocol".to_owned());
            let lower = hdr_name.to_ascii_lowercase();
            if inbound
                && request_headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(&lower))
            {
                return Err(invalid(
                    ed_header_path,
                    "earlyDataHeaderName conflicts with requestHeaders",
                ));
            }
            if !inbound
                && ordered_headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(&lower))
            {
                return Err(invalid(
                    ed_header_path,
                    "earlyDataHeaderName conflicts with headers",
                ));
            }
            Some(hdr_name)
        };

        let hb_interval = super_number(&mut settings, "heartbeatIntervalSecs")?;
        let hb_path = settings.field_path("heartbeatIntervalSecs");
        let heartbeat_period = match hb_interval {
            None => 0,
            Some(v) => u32::try_from(v)
                .map_err(|_| invalid(hb_path, "heartbeatIntervalSecs exceeds u32 range"))?,
        };
        let hb_type_path = settings.field_path("heartbeatType");
        let hb_type = match settings.take_exact("heartbeatType") {
            None => None,
            Some(Value::String(s)) => {
                if !matches!(s.as_str(), "ping" | "emptyFrame") {
                    return Err(invalid(
                        hb_type_path,
                        "heartbeatType must be \"ping\" or \"emptyFrame\"",
                    ));
                }
                Some(s)
            }
            Some(Value::Null) => {
                return Err(invalid(
                    hb_type_path,
                    "null is not a native configuration value",
                ));
            }
            Some(_) => return Err(wrong_type(hb_type_path, "string")),
        };
        let heartbeat_empty_frame = if heartbeat_period == 0 {
            if hb_type.is_some() {
                warnings.push(ConfigWarning {
                    path: hb_type_path,
                    message: "heartbeatType is ignored while heartbeatIntervalSecs is 0".into(),
                });
            }
            false
        } else {
            hb_type.as_deref() == Some("emptyFrame")
        };

        settings.finish()?;

        // Startup HTTP/1.1 wire budget checks (SSoT L563 / L1467).
        let encoded_early_len = if max_early_data > 0 {
            (max_early_data as usize * 4).div_ceil(3)
        } else {
            0
        };
        let target_len = raw_path.len()
            + if max_early_data > 0 && early_data_header.is_none() {
                encoded_early_len
            } else {
                0
            };
        let req_start_line_len = 4 + target_len + 11; // "GET <target> HTTP/1.1\r\n"
        if inbound {
            let mut over_4096 = false;
            let min_host_len = if hosts.is_empty() {
                header_line_wire_len("Host", "a")
            } else {
                let mut m = usize::MAX;
                for h in &hosts {
                    let l = header_line_wire_len("Host", h);
                    over_4096 |= l > crate::tcp_header::H1_WARN_LINE_BYTES;
                    m = m.min(l);
                }
                m
            };
            let mut req_lens = vec![
                min_host_len,
                header_line_wire_len("Upgrade", "websocket"),
                header_line_wire_len("Connection", "Upgrade"),
                header_line_wire_len("Sec-WebSocket-Version", "13"),
                "Sec-WebSocket-Key".len() + 2 + 24 + 2,
            ];
            for (name, vals) in &request_headers {
                let mut m = usize::MAX;
                for v in vals {
                    let l = header_line_wire_len(name, v);
                    if l > crate::tcp_header::H1_MAX_LINE_BYTES {
                        return Err(invalid(
                            source.clone(),
                            "HTTP/1.1 handshake header line exceeds 8192 bytes",
                        ));
                    }
                    over_4096 |= l > crate::tcp_header::H1_WARN_LINE_BYTES;
                    m = m.min(l);
                }
                req_lens.push(m);
            }
            if !literal_subprotocols.is_empty() {
                let mut m = usize::MAX;
                for tok in &literal_subprotocols {
                    let l = header_line_wire_len("Sec-WebSocket-Protocol", tok);
                    over_4096 |= l > crate::tcp_header::H1_WARN_LINE_BYTES;
                    m = m.min(l);
                }
                req_lens.push(m);
            }
            if let Some(hdr) = early_data_header.as_deref()
                && max_early_data > 0
            {
                req_lens.push(hdr.len() + 2 + encoded_early_len + 2);
            }
            validate_h1_wire_budget_ex(
                &source,
                req_start_line_len,
                &req_lens,
                over_4096,
                warnings,
            )?;

            // Validate 101 Switching Protocols response wire budget too.
            let mut resp_lens = vec![
                header_line_wire_len("Upgrade", "websocket"),
                header_line_wire_len("Connection", "Upgrade"),
                "Sec-WebSocket-Accept".len() + 2 + 28 + 2,
            ];
            for (name, val) in &response_headers {
                resp_lens.push(header_line_wire_len(name, val));
            }
            if let Some(max_tok) = literal_subprotocols
                .iter()
                .max_by_key(|t| t.len())
            {
                resp_lens.push(header_line_wire_len("Sec-WebSocket-Protocol", max_tok));
            } else if max_early_data > 0
                && early_data_header
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case("sec-websocket-protocol"))
            {
                resp_lens.push("Sec-WebSocket-Protocol".len() + 2 + encoded_early_len + 2);
            }
            validate_h1_wire_budget(
                &source,
                "HTTP/1.1 101 Switching Protocols\r\n".len(),
                &resp_lens,
                warnings,
            )?;
        } else {
            let host_len = hosts
                .first()
                .map_or_else(|| header_line_wire_len("Host", "a"), |h| header_line_wire_len("Host", h));
            let mut req_lens = vec![
                host_len,
                header_line_wire_len("Upgrade", "websocket"),
                header_line_wire_len("Connection", "Upgrade"),
                header_line_wire_len("Sec-WebSocket-Version", "13"),
                "Sec-WebSocket-Key".len() + 2 + 24 + 2,
            ];
            for (name, val) in &ordered_headers {
                req_lens.push(header_line_wire_len(name, val));
            }
            if let Some(hdr) = early_data_header.as_deref()
                && max_early_data > 0
            {
                req_lens.push(hdr.len() + 2 + encoded_early_len + 2);
            }
            validate_h1_wire_budget(&source, req_start_line_len, &req_lens, warnings)?;
        }

        Ok(Self {
            path: raw_path,
            url_path,
            query,
            host,
            headers: BTreeMap::new(),
            heartbeat_period,
            max_early_data,
            is_native: true,
            hosts,
            ordered_headers,
            request_headers,
            response_headers,
            literal_subprotocols,
            early_data_header,
            heartbeat_empty_frame,
        })
    }
}

fn super_number(object: &mut JsonObject, field: &str) -> Result<Option<u64>, ConfigError> {
    let path = object.field_path(field);
    let Some(value) = object.take_exact(field) else {
        return Ok(None);
    };
    crate::native::integer(&path, &value).map(Some)
}

pub(crate) fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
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

pub(crate) fn is_protected_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("sec-websocket-")
        || matches!(
            lower.as_str(),
            "connection"
                | "upgrade"
                | "content-length"
                | "transfer-encoding"
                | "trailer"
                | "te"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
        )
}

fn decode_component(input: &str, plus_as_space: bool, path: &str) -> Result<Vec<u8>, ConfigError> {
    let mut decoded = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let hex = bytes
                    .next()
                    .and_then(hex_digit)
                    .zip(bytes.next().and_then(hex_digit));
                let Some((high, low)) = hex else {
                    return Err(invalid(
                        path.to_owned(),
                        "WS URL contains an invalid percent escape",
                    ));
                };
                decoded.push((high << 4) | low);
            }
            b'+' if plus_as_space => decoded.push(b' '),
            byte => decoded.push(byte),
        }
    }
    Ok(decoded)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn invalid(path: String, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

fn wrong_type(path: String, expected: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::WrongType { expected })
}
