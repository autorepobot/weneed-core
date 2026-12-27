// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP/1.1 & HTTPS remote rule-set fetcher with strict redirect/Origin scoping,
//! Bootstrap DNS, direct `EgressFilter` checks, and cache validation.

use std::io;
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use weneed_config_adapter::{DirectDialSources, NativeRemoteGroupPlan, RemoteOrigin};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DetourSelection, DomainName, EgressFilter};

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::connection_budget::ConnectionPermit;
use crate::PathLease;
use crate::raw_native::RawNativeEndpoint;
use crate::reality_async::RustlsAsyncStream;
use crate::vless_raw_state::RawCounters;
use crate::PlatformNetwork;
use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};

mod detour_dial;
mod http_and_tls;

use detour_dial::{dial_hop, dial_hop_target};
pub(crate) use detour_dial::dial_detour_host_tcp;
pub(crate) use detour_dial::{
    ensure_startup_ws_resolved, open_detour_upload_ready, pick_static_group_leaf,
};
use http_and_tls::{
    HttpExchangeCtx, HttpsHopCtx, connect_https_initial_or_hop, execute_h2_exchange,
    execute_http1_exchange,
};

const MAX_REDIRECTS: usize = 5;
pub(super) const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

mod transport_owners;
pub(crate) use transport_owners::DetourTransportOwners;

#[derive(Clone, Debug)]
pub(crate) struct StartupWsTarget {
    pub(crate) domain: Box<str>,
    pub(crate) port: u16,
    pub(crate) resolver: Option<weneed_routing_core::DnsResolverId>,
    pub(crate) slot: Arc<std::sync::OnceLock<SocketAddr>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TargetHostFamily {
    Ipv4,
    Ipv6,
    Domain,
    Unix,
    Unknown,
}

impl TargetHostFamily {
    pub(crate) const fn label(self) -> Option<&'static str> {
        match self {
            Self::Ipv4 => Some("ipv4"),
            Self::Ipv6 => Some("ipv6"),
            Self::Domain => Some("domain"),
            Self::Unix => Some("unix"),
            Self::Unknown => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DetourMeta {
    pub(crate) tag: Box<str>,
    pub(crate) protocol: &'static str,
    pub(crate) server_host_family: TargetHostFamily,
}

impl DetourMeta {
    pub(crate) fn new(
        tag: impl Into<Box<str>>,
        protocol: &'static str,
        server_host_family: TargetHostFamily,
    ) -> Self {
        Self {
            tag: tag.into(),
            protocol,
            server_host_family,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DialPath {
    Direct {
        target_host_family: TargetHostFamily,
    },
    Detour {
        tag: Box<str>,
        group_tag: Option<Box<str>>,
        protocol: &'static str,
        server_host_family: TargetHostFamily,
    },
}

impl DialPath {
    pub(crate) fn from_meta(meta: &DetourMeta, group_tag: Option<Box<str>>) -> Self {
        Self::Detour {
            tag: meta.tag.clone(),
            group_tag,
            protocol: meta.protocol,
            server_host_family: meta.server_host_family,
        }
    }

    pub(crate) fn from_prepared_detour(detour: Option<&PreparedDetour>) -> Self {
        match detour {
            Some(detour) => Self::from_meta(detour.meta(), None),
            None => Self::Direct {
                target_host_family: TargetHostFamily::Unknown,
            },
        }
    }

    const fn is_ipv6_literal(&self) -> bool {
        match self {
            Self::Direct { target_host_family } => matches!(target_host_family, TargetHostFamily::Ipv6),
            Self::Detour {
                server_host_family, ..
            } => matches!(server_host_family, TargetHostFamily::Ipv6),
        }
    }

    const fn is_detour(&self) -> bool {
        matches!(self, Self::Detour { .. })
    }
}

impl std::fmt::Display for DialPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct { target_host_family } => {
                f.write_str("via direct")?;
                if let Some(label) = target_host_family.label() {
                    write!(f, " [target={label}]")?;
                }
                Ok(())
            }
            Self::Detour {
                tag,
                group_tag,
                protocol,
                server_host_family,
            } => {
                write!(f, "via detour \"{tag}\" ({protocol})")?;
                let family_key = if *protocol == "direct" {
                    "target"
                } else {
                    "server"
                };
                match (group_tag.as_deref(), server_host_family.label()) {
                    (Some(group), Some(family)) => {
                        write!(f, " [group=\"{group}\", {family_key}={family}]")?;
                    }
                    (Some(group), None) => {
                        write!(f, " [group=\"{group}\"]")?;
                    }
                    (None, Some(family)) => {
                        write!(f, " [{family_key}={family}]")?;
                    }
                    (None, None) => {}
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DialFailureCause {
    Outbound(crate::vless_raw_state::VlessRawFailure),
    Platform(PlatformNetworkError),
    Message(String),
}

impl std::fmt::Display for DialFailureCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Outbound(failure) => write!(f, "{failure}"),
            Self::Platform(err) => write!(f, "Platform({err:?})"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DialFailure {
    pub(crate) path: Option<DialPath>,
    pub(crate) cause: DialFailureCause,
}

impl std::fmt::Display for DialFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(path) => write!(f, "TCP dial failed {path}: {}", self.cause),
            None => write!(f, "TCP dial failed: {}", self.cause),
        }
    }
}

#[derive(Clone)]
pub(crate) enum PreparedDetour {
    Direct {
        meta: DetourMeta,
        upstream_selection: Option<Arc<DetourSelection>>,
        platform: Box<PlatformNetwork>,
        sources: DirectDialSources,
        send_through: Option<IpAddr>,
        egress_filter: Option<Arc<EgressFilter>>,
        domain_resolver: Option<weneed_routing_core::DnsResolverId>,
        identity_digest: [u8; 32],
    },
    Proxy {
        meta: DetourMeta,
        upstream_selection: Option<Arc<DetourSelection>>,
        endpoint: Arc<RawNativeEndpoint>,
        counters: Arc<RawCounters>,
        startup_ws_target: Option<StartupWsTarget>,
        _owners: Arc<DetourTransportOwners>,
        identity_digest: [u8; 32],
    },
    Group {
        meta: DetourMeta,
        selection: Arc<DetourSelection>,
        group_index: usize,
        leaves: std::collections::BTreeMap<usize, PreparedDetour>,
    },
    StaticGroup {
        meta: DetourMeta,
        member_indices: Box<[usize]>,
        fallback_index: Option<usize>,
        leaves: std::collections::BTreeMap<usize, PreparedDetour>,
    },
}

impl PreparedDetour {
    pub(crate) fn transport_owners(&self) -> Option<&Arc<DetourTransportOwners>> {
        match self {
            Self::Proxy { _owners: owners, .. } => Some(owners),
            Self::Group { leaves, .. } | Self::StaticGroup { leaves, .. } => {
                leaves.values().find_map(Self::transport_owners)
            }
            Self::Direct { .. } => None,
        }
    }

    pub(crate) fn selection(&self) -> Option<&Arc<DetourSelection>> {
        match self {
            Self::Direct { upstream_selection, .. } | Self::Proxy { upstream_selection, .. } => {
                upstream_selection.as_ref()
            }
            Self::Group { selection, .. } => Some(selection),
            Self::StaticGroup { .. } => None,
        }
    }

    pub(crate) fn meta(&self) -> &DetourMeta {
        match self {
            Self::Direct { meta, .. }
            | Self::Group { meta, .. }
            | Self::StaticGroup { meta, .. }
            | Self::Proxy { meta, .. } => meta,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CachedFetchMetadata<'a> {
    pub final_uri: &'a str,
    pub etag: Option<&'a str>,
    pub last_modified: Option<&'a str>,
    pub path_dns_digest: [u8; 32],
    pub tls_auth_gen: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FetchOutcome {
    NotModified,
    Fetched {
        final_uri: String,
        etag: Option<String>,
        last_modified: Option<String>,
        path_dns_digest: [u8; 32],
        tls_auth_gen: Option<u64>,
        payload: Vec<u8>,
    },
}

#[derive(Debug)]
pub(crate) enum FetchError {
    Cancelled,
    TimedOut,
    InvalidUrl(&'static str),
    InsecureRedirectDowngrade,
    InsecureHttpForbidden,
    TooManyRedirects,
    Dns(String),
    EgressDenied,
    Dial(DialFailure),
    Tls(String),
    HttpStatus(u16),
    ResponseTooLarge,
    MalformedResponse(&'static str),
}

impl FetchError {
    pub(crate) fn dial_message(message: impl Into<String>) -> Self {
        Self::Dial(DialFailure {
            path: None,
            cause: DialFailureCause::Message(message.into()),
        })
    }

    pub(crate) fn dial_with_path(path: DialPath, cause: DialFailureCause) -> Self {
        Self::Dial(DialFailure {
            path: Some(path),
            cause,
        })
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("remote rule-set fetch cancelled"),
            Self::TimedOut => f.write_str("remote rule-set fetch timed out"),
            Self::InvalidUrl(msg) | Self::MalformedResponse(msg) => f.write_str(msg),
            Self::InsecureRedirectDowngrade => {
                f.write_str("HTTPS remote rule-set refused downgrade redirect to HTTP")
            }
            Self::InsecureHttpForbidden => {
                f.write_str("redirect to non-loopback HTTP requires allowInsecureHttp: true")
            }
            Self::TooManyRedirects => f.write_str("remote rule-set exceeded maximum 5 redirects"),
            Self::Dns(msg) => write!(f, "DNS resolution failed: {msg}"),
            Self::EgressDenied => f.write_str("outbound target denied by direct egressFilter"),
            Self::Dial(dial) => write!(f, "{dial}"),
            Self::Tls(msg) => write!(f, "TLS configuration/handshake failed: {msg}"),
            Self::HttpStatus(code) => write!(f, "unexpected HTTP status {code}"),
            Self::ResponseTooLarge => f.write_str("remote rule-set exceeded maxSizeBytes"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FetchDiagnostic {
    pub(crate) summary: String,
    pub(crate) hints: Vec<&'static str>,
}

impl FetchDiagnostic {
    /// Concise single-line reason suitable for `ruleSetReloadFailed` event payloads.
    pub(crate) fn event_reason(&self) -> String {
        if self.hints.is_empty() {
            return self.summary.clone();
        }
        let mut out = self.summary.clone();
        for hint in &self.hints {
            out.push_str("; ");
            out.push_str(hint);
        }
        out
    }

    /// Human-readable multi-line diagnostic with indented `hint:` lines for stderr output.
    pub(crate) fn format_multiline(&self) -> String {
        if self.hints.is_empty() {
            return self.summary.clone();
        }
        let mut out = self.summary.clone();
        for hint in &self.hints {
            out.push_str("\n  ");
            out.push_str(hint);
        }
        out
    }
}

fn is_ipv6_or_unreachable_error(err: &FetchError) -> bool {
    let FetchError::Dial(dial) = err else {
        return false;
    };
    match &dial.cause {
        DialFailureCause::Platform(
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::NetworkUnreachable,
            }
            | PlatformNetworkError::SourceFamilyMismatch,
        ) => true,
        DialFailureCause::Outbound(failure) => matches!(
            failure.kind,
            crate::vless_raw_state::VlessRawFailureKind::Platform(
                PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::NetworkUnreachable,
                }
                | PlatformNetworkError::SourceFamilyMismatch,
            ) | crate::vless_raw_state::VlessRawFailureKind::Io(io::ErrorKind::NetworkUnreachable)
        ),
        _ => false,
    }
}

fn is_timeout_or_deadline_error(err: &FetchError) -> bool {
    match err {
        FetchError::TimedOut => true,
        FetchError::Dial(dial) => match &dial.cause {
            DialFailureCause::Platform(
                PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::TimedOut,
                }
                | PlatformNetworkError::Wait {
                    kind: PlatformIoErrorKind::TimedOut,
                }
                | PlatformNetworkError::DeadlineExceeded,
            ) => true,
            DialFailureCause::Outbound(failure) => matches!(
                failure.kind,
                crate::vless_raw_state::VlessRawFailureKind::Deadline
                    | crate::vless_raw_state::VlessRawFailureKind::Platform(
                        PlatformNetworkError::Connect {
                            kind: PlatformIoErrorKind::TimedOut,
                        }
                        | PlatformNetworkError::Wait {
                            kind: PlatformIoErrorKind::TimedOut,
                        }
                        | PlatformNetworkError::DeadlineExceeded,
                    )
                    | crate::vless_raw_state::VlessRawFailureKind::Io(io::ErrorKind::TimedOut)
            ),
            _ => false,
        },
        _ => false,
    }
}

/// Formats a secret-free, deterministic diagnostic and actionable `hint:` lines
/// for a remote rule-set cold-start or refresh failure.
pub(crate) fn format_fetch_diagnostic(
    err: &FetchError,
    detour: Option<&PreparedDetour>,
    cold_start: bool,
) -> FetchDiagnostic {
    let fallback_path = DialPath::from_prepared_detour(detour);
    let effective_path = match err {
        FetchError::Dial(dial) => dial.path.as_ref().unwrap_or(&fallback_path),
        _ => &fallback_path,
    };

    let summary = match err {
        FetchError::Dial(dial) if dial.path.is_some() => err.to_string(),
        FetchError::Dial(dial) => format!("TCP dial failed {effective_path}: {}", dial.cause),
        FetchError::TimedOut
        | FetchError::Dns(_)
        | FetchError::Tls(_)
        | FetchError::HttpStatus(_) => format!("{err} ({effective_path})"),
        _ => err.to_string(),
    };

    let mut hints = Vec::new();
    if is_ipv6_or_unreachable_error(err) {
        if effective_path.is_ipv6_literal() {
            hints.push(
                "hint: target uses an IPv6 literal and the host may lack IPv6 connectivity or a matching source address; check host IPv6, set dial.ipStrategy (\"ipv4Only\" or \"preferIpv4\") for domain targets, or use an IPv4 server address",
            );
        } else {
            hints.push(
                "hint: host may lack IPv6 connectivity or a matching source address; check host IPv6, set dial.ipStrategy (\"ipv4Only\" or \"preferIpv4\"), or use an IPv4 server address",
            );
        }
    } else if is_timeout_or_deadline_error(err) {
        let hint = match (cold_start, effective_path.is_detour()) {
            (true, true) => {
                "hint: detour server or remote rule-set endpoint timed out within the cold-start window; check connectivity to the detour server and dial.domainResolver"
            }
            (true, false) => {
                "hint: remote rule-set endpoint timed out within the cold-start window; check network connectivity, dial.domainResolver, or configure a reachable detour"
            }
            (false, true) => {
                "hint: detour server or remote rule-set endpoint timed out within the fetch window; check connectivity to the detour server and dial.domainResolver"
            }
            (false, false) => {
                "hint: remote rule-set endpoint timed out within the fetch window; check network connectivity or dial.domainResolver"
            }
        };
        hints.push(hint);
    } else if matches!(err, FetchError::Dns(_)) {
        hints.push("hint: verify DNS reachability and dial.domainResolver configuration");
    }

    if cold_start && !matches!(err, FetchError::Cancelled) {
        hints.push(
            "hint: cold-start fetch failed without fallback; configure general.state cache or initialPath for offline/weak-network startup",
        );
    }

    FetchDiagnostic { summary, hints }
}

#[derive(Clone, Debug)]
pub(super) struct ParsedHttpUrl {
    pub(super) canonical: String,
    pub(super) origin: RemoteOrigin,
    pub(super) connect_host: String,
    pub(super) host_header: String,
    pub(super) port: u16,
    pub(super) path_and_query: String,
    pub(super) is_loopback_literal: bool,
}

fn has_uri_scheme(reference: &str) -> bool {
    let Some((scheme, _)) = reference.split_once(':') else {
        return false;
    };
    scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// RFC 3986 section 5.2.4, applied only to absolute HTTP paths.
/// Empty segments are significant. Encoded slashes and dots remain opaque.
fn remove_dot_segments(path: &str) -> String {
    let mut segments = Vec::new();
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if path.ends_with("/.") || path.ends_with("/..") {
        segments.push("");
    }
    format!("/{}", segments.join("/"))
}

fn parse_redirect_url(raw: &str) -> Result<ParsedHttpUrl, FetchError> {
    let mut url = ParsedHttpUrl::parse(raw)?;
    let pq = &url.path_and_query;
    let (path, query) = pq.split_at(pq.find('?').unwrap_or(pq.len()));
    let mut normalized = remove_dot_segments(path);
    if normalized != path {
        normalized.push_str(query);
        let scheme = if url.origin.https { "https" } else { "http" };
        url.canonical = format!("{scheme}://{}{normalized}", url.host_header);
        url.path_and_query = normalized;
    }
    Ok(url)
}

impl ParsedHttpUrl {
    fn parse(raw: &str) -> Result<Self, FetchError> {
        if raw.is_empty()
            || raw.contains('#')
            || raw.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Err(FetchError::InvalidUrl("invalid characters or fragment in URL"));
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(FetchError::InvalidUrl("URL missing scheme"));
        };
        let https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(FetchError::InvalidUrl("URL scheme must be http or https"));
        };
        let (authority, tail) = match rest.find(['/', '?']) {
            Some(idx) => rest.split_at_checked(idx).unwrap_or((rest, "/")),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err(FetchError::InvalidUrl("URL userinfo is forbidden"));
        }
        let path_and_query = if tail.is_empty() {
            "/".to_owned()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };
        let (connect_host, bracketed, opt_port, is_loopback_literal) = parse_authority(authority)?;
        let default_port = if https { 443 } else { 80 };
        let port = opt_port.unwrap_or(default_port);
        let host_header = if port == default_port {
            bracketed.clone()
        } else {
            format!("{bracketed}:{port}")
        };
        let scheme_str = if https { "https" } else { "http" };
        let canonical = format!("{scheme_str}://{host_header}{path_and_query}");
        Ok(Self {
            canonical,
            origin: RemoteOrigin {
                https,
                host: connect_host.clone().into(),
                port,
            },
            connect_host,
            host_header,
            port,
            path_and_query,
            is_loopback_literal,
        })
    }

    fn resolve_redirect(&self, location: &str) -> Result<Self, FetchError> {
        let location = location.trim_matches([' ', '\t']);
        if location.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(FetchError::InvalidUrl("invalid redirect Location header"));
        }
        let reference = location.split_once('#').map_or(location, |(head, _)| head);
        if reference.is_empty() {
            return Ok(self.clone());
        }
        if has_uri_scheme(reference) {
            return parse_redirect_url(reference);
        }
        let scheme = if self.origin.https { "https" } else { "http" };
        if reference.starts_with("//") {
            return parse_redirect_url(&format!("{scheme}:{reference}"));
        }
        let authority = &self.host_header;
        let base = self.path_and_query.split_once('?').map_or(self.path_and_query.as_str(), |(p, _)| p);
        if reference.starts_with('?') {
            return Self::parse(&format!("{scheme}://{authority}{base}{reference}"));
        }
        let prefix = if reference.starts_with('/') {
            ""
        } else {
            base.rfind('/').and_then(|pos| base.get(..=pos)).unwrap_or("/")
        };
        parse_redirect_url(&format!("{scheme}://{authority}{prefix}{reference}"))
    }
}

fn parse_authority(authority: &str) -> Result<(String, String, Option<u16>, bool), FetchError> {
    if authority.is_empty() {
        return Err(FetchError::InvalidUrl("URL authority is empty"));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_text, tail)) = after_open.split_once(']') else {
            return Err(FetchError::InvalidUrl("malformed IPv6 host"));
        };
        let ip = ip_text
            .parse::<Ipv6Addr>()
            .map_err(|_| FetchError::InvalidUrl("invalid IPv6 literal"))?;
        let canonical = RemoteOrigin::canonical_literal(IpAddr::V6(ip))
            .ok_or(FetchError::InvalidUrl("remote URL requires a unicast IP literal"))?;
        let port = parse_port_tail(tail)?;
        let (bare, bracketed, is_loopback) = match canonical {
            IpAddr::V6(v6) => {
                let s = v6.to_string();
                (s.clone(), format!("[{s}]"), v6 == Ipv6Addr::LOCALHOST)
            }
            IpAddr::V4(v4) => {
                let s = v4.to_string();
                (s.clone(), s, v4 == Ipv4Addr::LOCALHOST)
            }
        };
        return Ok((bare, bracketed, port, is_loopback));
    }
    if authority.matches(':').count() > 1 {
        return Err(FetchError::InvalidUrl("unbracketed IPv6 host"));
    }
    let (host_text, port) = if let Some((h, tail)) = authority.split_once(':') {
        (h, parse_port_tail(&format!(":{tail}"))?)
    } else {
        (authority, None)
    };
    if host_text.is_empty() {
        return Err(FetchError::InvalidUrl("URL host is empty"));
    }
    if let Ok(ip) = host_text.parse::<Ipv4Addr>() {
        if RemoteOrigin::canonical_literal(IpAddr::V4(ip)).is_none() {
            return Err(FetchError::InvalidUrl("invalid IPv4 literal host"));
        }
        let s = ip.to_string();
        return Ok((s.clone(), s, port, ip == Ipv4Addr::LOCALHOST));
    }
    let domain = DomainName::from_hostname(host_text)
        .map_err(|_| FetchError::InvalidUrl("invalid URL domain host"))?;
    let s = domain.as_str().to_owned();
    Ok((s.clone(), s, port, false))
}

fn parse_port_tail(tail: &str) -> Result<Option<u16>, FetchError> {
    if tail.is_empty() {
        return Ok(None);
    }
    let Some(digits) = tail.strip_prefix(':') else {
        return Err(FetchError::InvalidUrl("invalid URL port delimiter"));
    };
    let port = digits
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or(FetchError::InvalidUrl("invalid URL port"))?;
    Ok(Some(port))
}

pub(super) struct CancelOnDrop(pub(super) CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(super) struct AbortOnDrop(pub(super) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) enum ConnectedStream {
    Direct {
        stream: TcpStream,
        _lease: PathLease,
        _permit: Option<ConnectionPermit>,
    },
    DetourDuplex {
        stream: tokio::io::DuplexStream,
        _bridge_cancel: CancelOnDrop,
    },
}

impl AsyncRead for ConnectedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct { stream, .. } => Pin::new(stream).poll_read(cx, buf),
            Self::DetourDuplex { stream, .. } => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnectedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct { stream, .. } => Pin::new(stream).poll_write(cx, buf),
            Self::DetourDuplex { stream, .. } => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct { stream, .. } => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::DetourDuplex { stream, .. } => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Direct { stream, .. } => stream.is_write_vectored(),
            Self::DetourDuplex { stream, .. } => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct { stream, .. } => Pin::new(stream).poll_flush(cx),
            Self::DetourDuplex { stream, .. } => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct { stream, .. } => Pin::new(stream).poll_shutdown(cx),
            Self::DetourDuplex { stream, .. } => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl weneed_platform_net::RecordPlaintextBudget for ConnectedStream {}

pub(super) enum HttpCarrier {
    Plain(ConnectedStream),
    Tls {
        stream: Box<RustlsAsyncStream<ClientConnection, ConnectedStream>>,
        negotiated_h2: bool,
    },
}

impl AsyncRead for HttpCarrier {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HttpCarrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls { stream, .. } => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl weneed_platform_net::RecordPlaintextBudget for HttpCarrier {
    fn effective_max_plaintext(&self) -> Option<usize> {
        match self {
            Self::Plain(_) => None,
            Self::Tls { stream, .. } => stream.effective_max_plaintext(),
        }
    }
}

fn resolve_redirect_hop(
    current: &ParsedHttpUrl,
    location: Option<&str>,
    group: &NativeRemoteGroupPlan,
    same_origin_chain: &mut bool,
) -> Result<ParsedHttpUrl, FetchError> {
    let Some(location) = location else {
        return Err(FetchError::MalformedResponse(
            "redirect missing Location header",
        ));
    };
    let next = current.resolve_redirect(location)?;
    if current.origin.https && !next.origin.https {
        return Err(FetchError::InsecureRedirectDowngrade);
    }
    if !next.origin.https && !next.is_loopback_literal && !group.allow_insecure_http {
        return Err(FetchError::InsecureHttpForbidden);
    }
    if !next.origin.same_origin(&group.origin) {
        *same_origin_chain = false;
    }
    Ok(next)
}

async fn connect_hop_carrier(ctx: &HttpsHopCtx<'_>) -> Result<(HttpCarrier, [u8; 32]), FetchError> {
    if ctx.current.origin.https {
        connect_https_initial_or_hop(ctx).await
    } else {
        let (stream, path_dns_digest) = dial_hop(
            ctx.current,
            ctx.group,
            ctx.detour,
            ctx.dns,
            ctx.platform,
            ctx.overall_deadline,
            ctx.cancel,
        )
        .await?;
        Ok((HttpCarrier::Plain(stream), path_dns_digest))
    }
}

#[cfg(test)]
pub(crate) async fn fetch_group(
    group: &NativeRemoteGroupPlan,
    detour: Option<&PreparedDetour>,
    dns: Option<&ConfiguredDnsResolver>,
    platform: &PlatformNetwork,
    cached: Option<CachedFetchMetadata<'_>>,
    cancel: &CancellationToken,
) -> Result<FetchOutcome, FetchError> {
    let tls_auth_gen = crate::live_reload::current_registry().map(|reg| reg.tls_auth_gen_handle());
    fetch_group_with_tls_auth_gen(
        group,
        detour,
        dns,
        platform,
        cached,
        cancel,
        tls_auth_gen.as_ref(),
    )
    .await
}

#[allow(
    clippy::too_many_lines,
    reason = "remote ruleSet HTTP/HTTPS fetch coordinates detour/direct dial, conditional headers, tlsAuthGen guard, redirects, and decompression"
)]
pub(crate) async fn fetch_group_with_tls_auth_gen(
    group: &NativeRemoteGroupPlan,
    detour: Option<&PreparedDetour>,
    dns: Option<&ConfiguredDnsResolver>,
    platform: &PlatformNetwork,
    cached: Option<CachedFetchMetadata<'_>>,
    cancel: &CancellationToken,
    tls_auth_gen: Option<&Arc<std::sync::atomic::AtomicU64>>,
) -> Result<FetchOutcome, FetchError> {
    let start_tls_auth_gen = tls_auth_gen.map(|g| g.load(std::sync::atomic::Ordering::Acquire));
    let max_group_bytes = group
        .declarations
        .iter()
        .map(|d| d.format.max_size_bytes())
        .max()
        .unwrap_or(64 * 1024 * 1024);
    let mut current = ParsedHttpUrl::parse(&group.canonical_url)?;
    let overall_deadline = Instant::now() + group.timeout;
    let mut same_origin_chain = true;
    let mut used_https = false;

    for hop in 0..=MAX_REDIRECTS {
        if cancel.is_cancelled() {
            return Err(FetchError::Cancelled);
        }
        if Instant::now() >= overall_deadline {
            return Err(FetchError::TimedOut);
        }
        let is_initial_origin = same_origin_chain && current.origin.same_origin(&group.origin);
        used_https |= current.origin.https;
        let hop_ctx = HttpsHopCtx {
            current: &current,
            group,
            detour,
            dns,
            platform,
            overall_deadline,
            cancel,
            is_initial_origin,
        };
        let (carrier, path_dns_digest) = connect_hop_carrier(&hop_ctx).await?;

        // Use conditional validation only when the same-origin chain reaches
        // cached canonical URI + matching DNS/path digest + matching TLS authentication generation.
        let conditional = cached.as_ref().filter(|c| {
            is_initial_origin
                && current.canonical == c.final_uri
                && path_dns_digest == c.path_dns_digest
                && (!used_https || c.tls_auth_gen == start_tls_auth_gen)
        });
        let exchange_ctx = HttpExchangeCtx {
            url: &current,
            group,
            is_initial_origin,
            conditional,
            max_body_bytes: max_group_bytes,
            deadline: overall_deadline,
            cancel,
        };
        let resp = match carrier {
            HttpCarrier::Tls {
                stream,
                negotiated_h2: true,
            } => execute_h2_exchange(*stream, &exchange_ctx).await?,
            other => execute_http1_exchange(other, &exchange_ctx).await?,
        };

        match resp.status {
            200 => {
                if used_https
                    && tls_auth_gen.map(|g| g.load(std::sync::atomic::Ordering::Acquire))
                        != start_tls_auth_gen
                {
                    return Err(FetchError::Tls(
                        "TLS authentication generation advanced during remote rule-set fetch"
                            .to_owned(),
                    ));
                }
                return Ok(FetchOutcome::Fetched {
                    final_uri: current.canonical,
                    etag: resp.etag,
                    last_modified: resp.last_modified,
                    path_dns_digest,
                    tls_auth_gen: start_tls_auth_gen,
                    payload: resp.body,
                });
            }
            304 => {
                if conditional.is_none() {
                    return Err(FetchError::MalformedResponse(
                        "unexpected 304 Not Modified without matching conditional validator",
                    ));
                }
                if used_https
                    && tls_auth_gen.map(|g| g.load(std::sync::atomic::Ordering::Acquire))
                        != start_tls_auth_gen
                {
                    return Err(FetchError::Tls(
                        "TLS authentication generation advanced during conditional 304 validation"
                            .to_owned(),
                    ));
                }
                return Ok(FetchOutcome::NotModified);
            }
            301 | 302 | 303 | 307 | 308 => {
                if hop == MAX_REDIRECTS {
                    return Err(FetchError::TooManyRedirects);
                }
                current = resolve_redirect_hop(
                    &current,
                    resp.location.as_deref(),
                    group,
                    &mut same_origin_chain,
                )?;
            }
            code => return Err(FetchError::HttpStatus(code)),
        }
    }
    Err(FetchError::TooManyRedirects)
}

pub(crate) async fn dial_url_stream(
    raw_url: &str,
    domain_resolver: Option<weneed_routing_core::DnsResolverId>,
    detour: Option<&PreparedDetour>,
    dns: Option<&ConfiguredDnsResolver>,
    platform: &PlatformNetwork,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<ConnectedStream, String> {
    let parsed = ParsedHttpUrl::parse(raw_url).map_err(|err| err.to_string())?;
    let (stream, _) = dial_hop_target(
        &parsed,
        domain_resolver,
        detour,
        dns,
        platform,
        deadline,
        cancel,
    )
    .await
    .map_err(|err| err.to_string())?;
    Ok(stream)
}

#[cfg(test)]
#[path = "../unit_tests/redirect_uri_reference_resolution_tests.rs"]
mod redirect_uri_reference_resolution_tests;
