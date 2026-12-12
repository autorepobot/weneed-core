// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use crate::json::JsonObject;
use crate::tcp_header::{
    H1HeaderEntry, WS_HANDSHAKE_FORBIDDEN_HEADERS_CI, flatten_headers, header_line_wire_len,
    is_common_forbidden_header_ci, parse_native_header_map, parse_nonempty_dedup_string_list,
    validate_h1_wire_budget, validate_h1_wire_budget_ex,
};
use crate::ws::is_token;
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

/// Maximum native `maxEarlyDataBytes` allowed on `HTTPUpgrade`.
pub const HTTP_UPGRADE_MAX_EARLY_DATA: u32 = 65_535;

/// An HTTP/1.1 Upgrade followed by an unframed VLESS byte stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpUpgradePlan {
    target: String,
    host: Option<String>,
    headers: BTreeMap<String, String>,
    fast_open: bool,
    early_data: Option<HttpUpgradeEarlyData>,
    is_native: bool,
    hosts: Vec<String>,
    ordered_headers: Vec<(String, String)>,
    request_headers: Vec<H1HeaderEntry>,
    response_headers: Vec<(String, String)>,
    pipelined_early_data_max: usize,
    accept_flexible_base64: bool,
}

impl HttpUpgradePlan {
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    #[must_use]
    pub const fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Send the unencoded initial bytes before reading the 101 response.
    #[must_use]
    pub const fn fast_open(&self) -> bool {
        self.fast_open
    }

    #[must_use]
    pub const fn early_data(&self) -> Option<&HttpUpgradeEarlyData> {
        self.early_data.as_ref()
    }

    #[must_use]
    pub const fn is_native(&self) -> bool {
        self.is_native
    }

    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    #[must_use]
    pub fn ordered_headers(&self) -> &[(String, String)] {
        &self.ordered_headers
    }

    #[must_use]
    pub fn request_headers(&self) -> &[H1HeaderEntry] {
        &self.request_headers
    }

    #[must_use]
    pub fn response_headers(&self) -> &[(String, String)] {
        &self.response_headers
    }

    #[must_use]
    pub const fn pipelined_early_data_max(&self) -> usize {
        self.pipelined_early_data_max
    }

    #[must_use]
    pub const fn accept_flexible_base64(&self) -> bool {
        self.accept_flexible_base64
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpUpgradeEarlyDataPlacement {
    Header(String),
    PathSuffix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpUpgradeEarlyData {
    placement: HttpUpgradeEarlyDataPlacement,
    max_bytes: usize,
    padded: bool,
}

impl HttpUpgradeEarlyData {
    #[must_use]
    pub const fn placement(&self) -> &HttpUpgradeEarlyDataPlacement {
        &self.placement
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[must_use]
    pub const fn padded(&self) -> bool {
        self.padded
    }
}

impl HttpUpgradePlan {
    #[allow(
        clippy::too_many_lines,
        reason = "native HTTPUpgrade parser validates path, hosts, headers, early-data bounds, and HTTP/1.1 wire budgets in one linear pass"
    )]
    pub(crate) fn from_native(
        mut settings: JsonObject,
        inbound: bool,
        authority: Option<&str>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let source = settings.path().to_owned();
        let path_field = settings.field_path("path");
        let target = match settings.take_exact("path") {
            None => "/".to_owned(),
            Some(Value::String(s)) => s,
            Some(Value::Null) => {
                return Err(invalid(
                    path_field,
                    "null is not a native configuration value",
                ));
            }
            Some(_) => return Err(ConfigError::new(path_field, ConfigErrorKind::WrongType { expected: "string" })),
        };
        if !valid_target_max(&target, 8192) {
            return Err(invalid(
                path_field,
                "HTTPUpgrade path must be an escaped origin-form request target",
            ));
        }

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
                        return Err(invalid(ipath, "duplicate host in HTTPUpgrade host array"));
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
            Some(_) => {
                return Err(ConfigError::new(
                    host_field,
                    ConfigErrorKind::WrongType { expected: "string" },
                ));
            }
        };
        let host = if hosts.len() == 1 {
            hosts.first().cloned()
        } else {
            None
        };

        let mut ordered_headers = Vec::new();
        let mut request_headers = Vec::new();
        let mut response_headers = Vec::new();

        if inbound {
            let req_path = settings.field_path("requestHeaders");
            if let Some(val) = settings.take_exact("requestHeaders") {
                request_headers = parse_native_header_map(
                    val,
                    &req_path,
                    WS_HANDSHAKE_FORBIDDEN_HEADERS_CI,
                    false,
                )?;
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

        let ed_limit_path = settings.field_path("maxEarlyDataBytes");
        let early = match settings.take_exact("maxEarlyDataBytes") {
            None => 0u64,
            Some(val) => crate::native::integer(&ed_limit_path, &val)?,
        };
        let early_bytes = u16::try_from(early)
            .ok()
            .filter(|&v| u32::from(v) <= HTTP_UPGRADE_MAX_EARLY_DATA)
            .map(usize::from)
            .ok_or_else(|| {
                invalid(
                    ed_limit_path,
                    "HTTPUpgrade maxEarlyDataBytes exceeds 65535 bytes",
                )
            })?;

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
            Some(_) => {
                return Err(ConfigError::new(
                    ed_header_path,
                    ConfigErrorKind::WrongType { expected: "string" },
                ));
            }
        };
        if let Some(hdr) = raw_ed_header.as_deref() {
            if hdr.is_empty() {
                return Err(invalid(
                    ed_header_path,
                    "HTTPUpgrade requires a non-empty earlyDataHeaderName",
                ));
            }
            let lower = hdr.to_ascii_lowercase();
            if !hdr.bytes().all(is_token)
                || is_common_forbidden_header_ci(&lower)
                || WS_HANDSHAKE_FORBIDDEN_HEADERS_CI.contains(&lower.as_str())
            {
                return Err(invalid(
                    ed_header_path,
                    "invalid or reserved HTTPUpgrade earlyDataHeaderName",
                ));
            }
        }

        settings.finish()?;

        let mut early_data = None;
        let mut pipelined_early_data_max = 0usize;
        if early_bytes == 0 {
            if raw_ed_header.is_some() {
                warnings.push(ConfigWarning {
                    path: ed_header_path,
                    message: "earlyDataHeaderName has no effect while maxEarlyDataBytes is 0"
                        .into(),
                });
            }
        } else if !inbound && raw_ed_header.is_none() {
            pipelined_early_data_max = early_bytes;
        } else {
            let hdr_name = raw_ed_header
                .unwrap_or_else(|| "Sec-WebSocket-Protocol".to_owned());
            let lower = hdr_name.to_ascii_lowercase();
            let collision = if inbound {
                request_headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(&lower))
            } else {
                ordered_headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(&lower))
            };
            if collision {
                return Err(invalid(
                    ed_header_path,
                    "earlyDataHeaderName conflicts with custom HTTP headers",
                ));
            }
            early_data = Some(HttpUpgradeEarlyData {
                placement: HttpUpgradeEarlyDataPlacement::Header(hdr_name),
                max_bytes: early_bytes,
                padded: true,
            });
        }

        // Startup HTTP/1.1 wire budget checks (SSoT L570 / L1474).
        let req_start_line_len = 4 + target.len() + 11;
        let encoded_early_len = early_data
            .as_ref()
            .map_or(0, |ed| ed.max_bytes().div_ceil(3) * 4);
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
                header_line_wire_len("Connection", "Upgrade"),
                header_line_wire_len("Upgrade", "websocket"),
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
            if let Some(ed) = &early_data
                && let HttpUpgradeEarlyDataPlacement::Header(hdr) = ed.placement()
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

            let mut resp_lens = vec![
                header_line_wire_len("Connection", "Upgrade"),
                header_line_wire_len("Upgrade", "websocket"),
                "Sec-WebSocket-Accept".len() + 2 + 28 + 2,
            ];
            for (name, val) in &response_headers {
                resp_lens.push(header_line_wire_len(name, val));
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
                header_line_wire_len("Connection", "Upgrade"),
                header_line_wire_len("Upgrade", "websocket"),
            ];
            for (name, val) in &ordered_headers {
                req_lens.push(header_line_wire_len(name, val));
            }
            if let Some(ed) = &early_data
                && let HttpUpgradeEarlyDataPlacement::Header(hdr) = ed.placement()
            {
                req_lens.push(hdr.len() + 2 + encoded_early_len + 2);
            }
            validate_h1_wire_budget(&source, req_start_line_len, &req_lens, warnings)?;
        }

        Ok(Self {
            target,
            host,
            headers: BTreeMap::new(),
            fast_open: pipelined_early_data_max > 0,
            early_data,
            is_native: true,
            hosts,
            ordered_headers,
            request_headers,
            response_headers,
            pipelined_early_data_max,
            accept_flexible_base64: inbound && early_bytes > 0,
        })
    }
}

fn valid_target_max(value: &str, max_len: usize) -> bool {
    if value.len() > max_len || !value.starts_with('/') || value.starts_with("//") {
        return false;
    }
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' if bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()) => {}
            b'%' => return false,
            byte if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&byte) => {}
            _ => return false,
        }
    }
    true
}

fn invalid(path: String, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}
