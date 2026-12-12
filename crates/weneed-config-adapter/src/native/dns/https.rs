// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;

use crate::json::{JsonObject, field_path};
use crate::{ConfigError, RawTlsClientPlan};

use super::super::transport::normalize_authority;
use super::super::tun::TunHostPlatform;
use super::super::{invalid, optional_string, take_object, wrong_type};
use super::peer::{NativeTrustedPeerPlan, parse_trusted_peer};
use super::{NativeDnsResolverKind, NativeDnsServer};

const MAX_HEADER_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeDnsHttpMethod {
    Post,
    Get,
}

#[derive(Clone, Eq, PartialEq)]
pub struct NativeDnsHttpPlan {
    pub server: NativeDnsServer,
    pub authority: String,
    pub path: String,
    pub method: NativeDnsHttpMethod,
    pub headers: BTreeMap<String, Box<[String]>>,
    pub retries: u16,
    pub padding: bool,
    trusted_peer: Option<super::peer::NativeTrustedPeerPlan>,
}

impl NativeDnsHttpPlan {
    #[must_use]
    pub fn trusted_peer(&self) -> Option<(Option<u32>, Option<u32>, [u8; 32])> {
        self.trusted_peer
            .as_ref()
            .map(super::peer::NativeTrustedPeerPlan::as_tuple)
    }
}

impl fmt::Debug for NativeDnsHttpPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeDnsHttpPlan")
            .field("server", &self.server)
            .field("method", &self.method)
            .field("retries", &self.retries)
            .field("padding", &self.padding)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDnsHttpsPlan {
    pub http: NativeDnsHttpPlan,
    pub tls: RawTlsClientPlan,
}

pub(super) fn parse(
    mut settings: JsonObject,
    server: NativeDnsServer,
    tls: RawTlsClientPlan,
    explicit_name: bool,
    retries: u16,
    padding: bool,
) -> Result<NativeDnsHttpsPlan, ConfigError> {
    if settings.take_exact("trustedPeer").is_some() {
        return Err(invalid(
            settings.field_path("trustedPeer"),
            "settings.trustedPeer is only supported on tcp and http DNS resolvers",
        ));
    }
    let http = parse_http(
        settings,
        server,
        explicit_name.then(|| tls.server_name()),
        443,
        retries,
        padding,
        None,
    )?;
    Ok(NativeDnsHttpsPlan { http, tls })
}

pub(super) fn parse_cleartext(
    mut settings: JsonObject,
    server: NativeDnsServer,
    retries: u16,
    padding: bool,
    tun_platform: TunHostPlatform,
) -> Result<NativeDnsResolverKind, ConfigError> {
    let h2c = match optional_string(&mut settings, "httpVersion")?.as_deref() {
        None | Some("h1") => false,
        Some("h2c") => true,
        _ => {
            return Err(invalid(
                settings.field_path("httpVersion"),
                "expected h1 or h2c",
            ));
        }
    };
    let trusted_peer = take_object(&mut settings, "trustedPeer")?
        .map(|obj| parse_trusted_peer(obj, "http", server.unix_path(), tun_platform))
        .transpose()?;
    let plan = Box::new(parse_http(
        settings,
        server,
        None,
        80,
        retries,
        padding,
        trusted_peer,
    )?);
    Ok(if h2c {
        NativeDnsResolverKind::Http2c(plan)
    } else {
        NativeDnsResolverKind::Http(plan)
    })
}

fn parse_http(
    mut settings: JsonObject,
    server: NativeDnsServer,
    explicit_name: Option<&str>,
    default_port: u16,
    retries: u16,
    padding: bool,
    trusted_peer: Option<NativeTrustedPeerPlan>,
) -> Result<NativeDnsHttpPlan, ConfigError> {
    let host_path = settings.field_path("host");
    let authority = match optional_string(&mut settings, "host")? {
        Some(host) => normalize_authority(&host, &host_path)?,
        None => match explicit_name {
            Some(name) => normalize_authority(name, &host_path)?,
            None => {
                if server.unix_path().is_some() {
                    "localhost".to_owned()
                } else {
                    let host = normalize_authority(&server.address.as_text(), &host_path)?;
                    if server.port == default_port {
                        host
                    } else {
                        format!("{host}:{}", server.port)
                    }
                }
            }
        },
    };
    let path = optional_string(&mut settings, "path")?.unwrap_or_else(|| "/dns-query".into());
    if !path.starts_with('/') {
        return Err(invalid(
            settings.field_path("path"),
            "DoH path must start with /",
        ));
    }
    let method = match optional_string(&mut settings, "method")?.as_deref() {
        None => NativeDnsHttpMethod::Post,
        Some(value) if value.eq_ignore_ascii_case("POST") => NativeDnsHttpMethod::Post,
        Some(value) if value.eq_ignore_ascii_case("GET") => NativeDnsHttpMethod::Get,
        Some(_) => {
            return Err(invalid(
                settings.field_path("method"),
                "expected GET or POST",
            ));
        }
    };
    let headers = take_headers(&mut settings)?;
    settings.finish()?;
    Ok(NativeDnsHttpPlan {
        server,
        authority,
        path,
        method,
        headers,
        retries,
        padding,
        trusted_peer,
    })
}

fn take_headers(settings: &mut JsonObject) -> Result<BTreeMap<String, Box<[String]>>, ConfigError> {
    let path = settings.field_path("headers");
    let Some(headers) = settings.take_exact("headers") else {
        return Ok(BTreeMap::new());
    };
    let Value::Object(headers) = headers else {
        return Err(wrong_type(path, "object of HTTP headers"));
    };
    let mut result = BTreeMap::new();
    let mut total = 0;
    for (name, value) in headers {
        let field = field_path(&path, &name);
        if name.is_empty() || !name.bytes().all(crate::ws::is_token) {
            return Err(invalid(field, "expected an HTTP header token"));
        }
        let name = name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "accept"
                | "accept-encoding"
                | "content-type"
                | "content-length"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) {
            return Err(invalid(field, "DoH protocol headers cannot be overridden"));
        }
        if result.contains_key(&name) {
            return Err(invalid(
                field,
                "HTTP header names must be unique ignoring ASCII case",
            ));
        }
        let values = match value {
            Value::String(value) => vec![Value::String(value)],
            Value::Array(values) if !values.is_empty() => values,
            _ => return Err(wrong_type(field, "string or nonempty array of strings")),
        };
        let mut parsed = Vec::with_capacity(values.len().min(128));
        for value in values {
            let Value::String(value) = value else {
                return Err(wrong_type(&field, "string header value"));
            };
            if value.starts_with([' ', '\t'])
                || value.ends_with([' ', '\t'])
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t')
            {
                return Err(invalid(&field, "invalid HTTP header value"));
            }
            total += name.len() + value.len() + 32;
            if total > MAX_HEADER_BYTES {
                return Err(invalid(path, "DoH custom headers exceed 16 KiB"));
            }
            parsed.push(value);
        }
        result.insert(name, parsed.into_boxed_slice());
    }
    Ok(result)
}
