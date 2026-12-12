// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use http::Uri;
use rustls::pki_types::{DnsName, ServerName};

pub const MAX_DOH_RESPONSE_BYTES: usize = 65_535;
pub(super) const MAX_DOH_REQUEST_BYTES: usize = 512;
pub(super) const MAX_DOH_URI_BYTES: usize = 4_096;
pub(super) const MAX_DOH_PATH_AND_QUERY_BYTES: usize = 2_048;
pub(super) const MAX_DOH_HEADER_LIST_BYTES: u32 = 16 * 1_024;
pub(super) const DNS_MEDIA_TYPE: &str = "application/dns-message";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PreparedDohEndpoint {
    pub(super) host: PreparedDohHost,
    pub(super) port: u16,
    pub(super) canonical_url: Box<str>,
    pub(super) authority: Box<str>,
    pub(super) path_and_query: Box<str>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum PreparedDohHost {
    Ip(IpAddr),
    Domain(DnsName<'static>),
}

impl PreparedDohEndpoint {
    #[must_use]
    pub const fn literal_socket(&self) -> Option<SocketAddr> {
        match self.host {
            PreparedDohHost::Ip(address) => Some(SocketAddr::new(address, self.port)),
            PreparedDohHost::Domain(_) => None,
        }
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        match &self.host {
            PreparedDohHost::Ip(_) => None,
            PreparedDohHost::Domain(domain) => Some(domain.as_ref()),
        }
    }

    pub(super) fn tls_server_name(&self) -> ServerName<'static> {
        match &self.host {
            PreparedDohHost::Ip(address) => ServerName::IpAddress((*address).into()),
            PreparedDohHost::Domain(domain) => ServerName::DnsName(domain.clone()),
        }
    }

    #[must_use]
    pub fn canonical_url(&self) -> &str {
        &self.canonical_url
    }

    #[cfg(test)]
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    #[cfg(test)]
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DohUriError {
    PortField,
    TooLong,
    Invalid,
    InvalidDomain,
}

/// Parses and canonicalizes an HTTPS `DoH` endpoint URI.
///
/// # Errors
///
/// Returns [`DohUriError`] if a separate `configured_port` was supplied, the URI
/// exceeds configured length bounds, or the scheme, host, port, path, or query is invalid.
pub fn prepare_doh_endpoint(
    value: &str,
    configured_port: u16,
) -> Result<PreparedDohEndpoint, DohUriError> {
    if configured_port != 0 {
        return Err(DohUriError::PortField);
    }
    prepare_doh_uri(value, "https", 443)
}

/// Parses and canonicalizes a cleartext HTTP `DoH` endpoint URI.
///
/// # Errors
///
/// Returns [`DohUriError`] if the URI exceeds configured length bounds or the scheme,
/// host, port, path, or query is invalid.
pub fn prepare_cleartext_doh_endpoint(value: &str) -> Result<PreparedDohEndpoint, DohUriError> {
    prepare_doh_uri(value, "http", 80)
}

pub(super) fn prepare_doh_uri(value: &str, wire_scheme: &str, default_port: u16) -> Result<PreparedDohEndpoint, DohUriError> {
    if value.len() > MAX_DOH_URI_BYTES
        || !value.is_ascii()
        || value.contains('#')
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(DohUriError::TooLong);
    }
    let parse_value = normalize_query_only_path(value)?;
    let uri = parse_value
        .parse::<Uri>()
        .map_err(|_| DohUriError::Invalid)?;
    let scheme = uri.scheme_str().ok_or(DohUriError::Invalid)?;
    if !scheme.eq_ignore_ascii_case(wire_scheme) {
        return Err(DohUriError::Invalid);
    }
    let authority = uri.authority().ok_or(DohUriError::Invalid)?;
    let raw_authority = authority.as_str();
    if raw_authority.is_empty() || raw_authority.contains('@') {
        return Err(DohUriError::Invalid);
    }
    let (host, explicit_port) = parse_authority(raw_authority)?;
    let port = explicit_port.unwrap_or(default_port);
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    if !path_and_query.starts_with('/')
        || path_and_query.len() > MAX_DOH_PATH_AND_QUERY_BYTES
        || path_and_query.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(DohUriError::TooLong);
    }
    if !has_valid_path_and_query(path_and_query) {
        return Err(DohUriError::Invalid);
    }

    let canonical_authority = match (&host, explicit_port) {
        (PreparedDohHost::Ip(IpAddr::V4(address)), Some(port)) => {
            format!("{address}:{port}")
        }
        (PreparedDohHost::Ip(IpAddr::V4(address)), None) => address.to_string(),
        (PreparedDohHost::Ip(IpAddr::V6(address)), Some(port)) => {
            format!("[{address}]:{port}")
        }
        (PreparedDohHost::Ip(IpAddr::V6(address)), None) => format!("[{address}]"),
        (PreparedDohHost::Domain(domain), Some(port)) => {
            format!("{}:{port}", domain.as_ref())
        }
        (PreparedDohHost::Domain(domain), None) => domain.as_ref().to_owned(),
    };
    let canonical_url = format!("{wire_scheme}://{canonical_authority}{path_and_query}");
    canonical_url
        .parse::<Uri>()
        .map_err(|_| DohUriError::Invalid)?;
    Ok(PreparedDohEndpoint {
        host,
        port,
        canonical_url: canonical_url.into_boxed_str(),
        authority: canonical_authority.into_boxed_str(),
        path_and_query: path_and_query.to_owned().into_boxed_str(),
    })
}

pub(super) fn parse_authority(value: &str) -> Result<(PreparedDohHost, Option<u16>), DohUriError> {
    if let Some(bracketed) = value.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or(DohUriError::Invalid)?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(parse_explicit_port(
                suffix.strip_prefix(':').ok_or(DohUriError::Invalid)?,
            )?)
        };
        let address = host.parse::<Ipv6Addr>().map_err(|_| DohUriError::Invalid)?;
        return Ok((PreparedDohHost::Ip(IpAddr::V6(address)), port));
    }

    let (host, port) = match value.split_once(':') {
        Some((host, port)) => (host, Some(parse_explicit_port(port)?)),
        None => (value, None),
    };
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok((PreparedDohHost::Ip(IpAddr::V4(address)), port));
    }
    let domain = canonical_doh_domain(host)?;
    Ok((PreparedDohHost::Domain(domain), port))
}

pub(super) fn canonical_doh_domain(value: &str) -> Result<DnsName<'static>, DohUriError> {
    if value.ends_with("..") {
        return Err(DohUriError::InvalidDomain);
    }
    let canonical = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if canonical.is_empty() || canonical.len() > 253 {
        return Err(DohUriError::InvalidDomain);
    }
    for label in canonical.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return Err(DohUriError::InvalidDomain);
        }
    }
    DnsName::try_from(canonical).map_err(|_| DohUriError::InvalidDomain)
}

pub(super) fn parse_explicit_port(value: &str) -> Result<u16, DohUriError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DohUriError::Invalid);
    }
    let port = value.parse::<u16>().map_err(|_| DohUriError::Invalid)?;
    (port != 0).then_some(port).ok_or(DohUriError::Invalid)
}

pub(super) fn has_valid_path_and_query(value: &str) -> bool {
    let (path, query) = value
        .split_once('?')
        .map_or((value, None), |(path, query)| (path, Some(query)));
    valid_rfc3986_component(path, false)
        && query.is_none_or(|query| valid_rfc3986_component(query, true))
}

pub(super) fn valid_rfc3986_component(value: &str, allow_question: bool) -> bool {
    let mut bytes = value.as_bytes().iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (Some(hi), Some(lo)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return false;
            }
        } else if !(is_rfc3986_pchar(byte) || byte == b'/' || (allow_question && byte == b'?')) {
            return false;
        }
    }
    true
}

pub(super) const fn is_rfc3986_pchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

pub(super) fn normalize_query_only_path(value: &str) -> Result<Cow<'_, str>, DohUriError> {
    let authority_start = value
        .find("://")
        .and_then(|pos| pos.checked_add(3))
        .ok_or(DohUriError::Invalid)?;
    let suffix = value.get(authority_start..).ok_or(DohUriError::Invalid)?;
    let Some(query_offset) = suffix.find('?') else {
        return Ok(Cow::Borrowed(value));
    };
    let (before_query, _) = suffix
        .split_at_checked(query_offset)
        .ok_or(DohUriError::Invalid)?;
    if before_query.contains('/') {
        return Ok(Cow::Borrowed(value));
    }
    let query_offset = authority_start
        .checked_add(query_offset)
        .ok_or(DohUriError::Invalid)?;
    let (head, tail) = value
        .split_at_checked(query_offset)
        .ok_or(DohUriError::Invalid)?;
    let mut normalized = String::with_capacity(value.len() + 1);
    normalized.push_str(head);
    normalized.push('/');
    normalized.push_str(tail);
    if normalized.len() > MAX_DOH_URI_BYTES {
        return Err(DohUriError::TooLong);
    }
    Ok(Cow::Owned(normalized))
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum DohTrustIdentity {
    Cleartext,
    PublicWebPki,
    ConfiguredPemRoots,
    #[cfg(test)]
    Test(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DohPoolBuildError {
    TlsConfiguration,
}

impl fmt::Display for DohPoolBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("configured DoH TLS profile could not be constructed")
    }
}

impl Error for DohPoolBuildError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DohFailure {
    Cancelled,
    NetworkScope,
    DeadlineExceeded,
    PoolClosed,
    SocketLimit,
    GenerationExhausted,
    Tcp,
    Tls,
    Alpn,
    H2Settings,
    H2GoAway,
    H2StreamReset,
    H2PeerEof,
    H2,
    HttpStatus(u16),
    ContentType,
    ContentEncoding,
    ContentLength,
    BodyTooLarge,
    MalformedHttp,
    LocalConstruction,
}

impl DohFailure {
    pub(super) const fn retires_connection(self) -> bool {
        matches!(
            self,
            Self::NetworkScope
                | Self::H2Settings
                | Self::H2GoAway
                | Self::H2PeerEof
                | Self::H2
                | Self::Tls
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DohRetirementHistory {
    pub first: u64,
    pub last: u64,
}

#[derive(Debug)]
pub struct DohQueryResult {
    pub body: Vec<u8>,
    pub age: Duration,
    pub connection_generation: u64,
    pub new_connections: usize,
}

pub struct DohHttpResponse {
    pub body: Vec<u8>,
    pub age: Duration,
}

#[derive(Debug)]
pub struct DohQueryError {
    pub failure: DohFailure,
    pub new_connections: usize,
    pub retirements: Option<DohRetirementHistory>,
    pub endpoint_retry: DohEndpointRetry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DohEndpointRetry {
    Never,
    AlternateEndpointPreBody,
}

impl DohQueryError {
    pub(super) const fn new(
        failure: DohFailure,
        new_connections: usize,
        endpoint_retry: DohEndpointRetry,
    ) -> Self {
        Self {
            failure,
            new_connections,
            retirements: None,
            endpoint_retry,
        }
    }

    pub(super) const fn with_retirements(
        failure: DohFailure,
        first: Option<u64>,
        last: Option<u64>,
        new_connections: usize,
        endpoint_retry: DohEndpointRetry,
    ) -> Self {
        let retirements = match (first, last) {
            (Some(first), Some(last)) => Some(DohRetirementHistory { first, last }),
            (Some(generation), None) | (None, Some(generation)) => Some(DohRetirementHistory {
                first: generation,
                last: generation,
            }),
            (None, None) => None,
        };
        Self {
            failure,
            new_connections,
            retirements,
            endpoint_retry,
        }
    }
}

pub(super) const fn alternate_endpoint_retry(
    failure: DohFailure,
    body_not_committed: bool,
) -> DohEndpointRetry {
    if body_not_committed
        && matches!(
            failure,
            DohFailure::DeadlineExceeded
                | DohFailure::Tcp
                | DohFailure::Tls
                | DohFailure::Alpn
                | DohFailure::H2Settings
                | DohFailure::H2GoAway
                | DohFailure::H2StreamReset
                | DohFailure::H2PeerEof
                | DohFailure::H2
        )
    {
        DohEndpointRetry::AlternateEndpointPreBody
    } else {
        DohEndpointRetry::Never
    }
}

pub(super) const fn finish_query_error(
    failure: DohFailure,
    first_retired: Option<u64>,
    last_retired: Option<u64>,
    new_connections: usize,
    body_not_committed: bool,
) -> DohQueryError {
    DohQueryError::with_retirements(
        failure,
        first_retired,
        last_retired,
        new_connections,
        alternate_endpoint_retry(failure, body_not_committed),
    )
}

pub(super) fn validate_query_message(dns_message: &[u8]) -> Result<(), DohQueryError> {
    if dns_message.is_empty() || dns_message.len() > MAX_DOH_REQUEST_BYTES {
        Err(DohQueryError::new(
            DohFailure::LocalConstruction,
            0,
            DohEndpointRetry::Never,
        ))
    } else {
        Ok(())
    }
}

