// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Effective upload modes, request templates, and header materialization for XHTTP clients.

use std::sync::Arc;

use http::{HeaderName, HeaderValue, Method, Request, Uri, Version};
use weneed_config_adapter::{NativeXmuxRange, XhttpMode, XhttpPlan};

use crate::xhttp_packet_materialize::{PacketRequestParts, materialize_stream_request};
use crate::xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketRequestBuildError, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection, ResolvedPacketFetchHeaders,
    XhttpStreamRequestKind, XhttpStreamRequestTemplate,
};

pub const PACKET_WRITE_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(feature = "transport-xhttp")]
pub type XhttpDownloadStream = Box<dyn tokio::io::AsyncRead + Send + Unpin>;

/// Effective XHTTP mode after applying the Reality-specific `auto` rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpClientMode {
    StreamOne,
    StreamUp,
    PacketUp,
}

#[derive(Clone, Debug)]
pub enum PreparedRequestSet {
    StreamOne(XhttpStreamRequestTemplate),
    StreamUp {
        upload: XhttpStreamRequestTemplate,
        download: XhttpStreamRequestTemplate,
    },
    PacketUp {
        upload: Arc<PacketRequestTemplate>,
        download: XhttpStreamRequestTemplate,
        max_payload_bytes: usize,
    },
}

impl PreparedRequestSet {
    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn replace_download(
        &mut self,
        plan: &XhttpPlan,
        endpoint: PacketHttpEndpoint,
    ) -> Result<(), PacketRequestBuildError> {
        let (template, kind) = match self {
            Self::StreamUp { download, .. } => (download, XhttpStreamRequestKind::StreamDown),
            Self::PacketUp { download, .. } => (download, XhttpStreamRequestKind::PacketDown),
            Self::StreamOne(_) => return Err(PacketRequestBuildError::UnsupportedMode),
        };
        let headers = resolve_fetch_headers(plan)?;
        *template = XhttpStreamRequestTemplate::from_xhttp(plan, kind, endpoint, headers)?;
        Ok(())
    }
}

/// # Errors
///
/// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
pub fn prepare_requests(
    xhttp: &XhttpPlan,
    endpoint: PacketHttpEndpoint,
    headers: ResolvedPacketFetchHeaders,
    reality: bool,
) -> Result<(XhttpClientMode, PreparedRequestSet), PacketRequestBuildError> {
    match xhttp.mode() {
        XhttpMode::Auto if !reality => Ok((
            XhttpClientMode::PacketUp,
            PreparedRequestSet::PacketUp {
                upload: Arc::new(PacketRequestTemplate::from_xhttp(
                    xhttp,
                    PacketUpSelection::ResolvedAuto,
                    endpoint.clone(),
                    headers.clone(),
                )?),
                download: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::PacketDown,
                    endpoint,
                    headers,
                )?,
                max_payload_bytes: effective_packet_payload_bytes(xhttp)?,
            },
        )),
        XhttpMode::Auto | XhttpMode::StreamOne => Ok((
            XhttpClientMode::StreamOne,
            PreparedRequestSet::StreamOne(XhttpStreamRequestTemplate::from_xhttp(
                xhttp,
                XhttpStreamRequestKind::StreamOneUpload,
                endpoint,
                headers,
            )?),
        )),
        XhttpMode::StreamUp => Ok((
            XhttpClientMode::StreamUp,
            PreparedRequestSet::StreamUp {
                upload: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::StreamUpUpload,
                    endpoint.clone(),
                    headers.clone(),
                )?,
                download: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::StreamDown,
                    endpoint,
                    headers,
                )?,
            },
        )),
        XhttpMode::PacketUp => Ok((
            XhttpClientMode::PacketUp,
            PreparedRequestSet::PacketUp {
                upload: Arc::new(PacketRequestTemplate::from_xhttp(
                    xhttp,
                    PacketUpSelection::Explicit,
                    endpoint.clone(),
                    headers.clone(),
                )?),
                download: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::PacketDown,
                    endpoint,
                    headers,
                )?,
                max_payload_bytes: effective_packet_payload_bytes(xhttp)?,
            },
        )),
    }
}

pub(crate) fn effective_packet_payload_bytes(
    xhttp: &XhttpPlan,
) -> Result<usize, PacketRequestBuildError> {
    let configured = xhttp.stream_up().max_each_post_bytes().to();
    if configured == 0 {
        return Ok(PACKET_WRITE_CHUNK_BYTES);
    }
    let configured =
        usize::try_from(configured).map_err(|_| PacketRequestBuildError::InvalidRequestPlan)?;
    Ok(configured.min(PACKET_WRITE_CHUNK_BYTES))
}

pub const DEFAULT_NATIVE_XHTTP_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

/// # Errors
///
/// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
pub fn resolve_fetch_headers(
    xhttp: &XhttpPlan,
) -> Result<ResolvedPacketFetchHeaders, PacketRequestBuildError> {
    let header_pairs = xhttp.outbound_header_fields();
    let mut fields = if xhttp.native().is_some() && !header_pairs.is_empty() {
        header_pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect::<Vec<_>>()
    } else {
        xhttp
            .headers()
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>()
    };
    if xhttp.native().is_some() {
        if find_header(&fields, "User-Agent").is_none() {
            set_header(&mut fields, "User-Agent", DEFAULT_NATIVE_XHTTP_USER_AGENT);
        }
        return materialize_fetch_headers(fields);
    }
    let user_agent = find_header(&fields, "User-Agent").map(|(_, value)| value.to_owned());
    let browser = user_agent.as_deref().unwrap_or("chrome");
    match browser {
        "chrome" => apply_fetch_profile(&mut fields, FetchProfile::Chrome),
        "edge" => apply_fetch_profile(&mut fields, FetchProfile::Edge),
        "firefox" => apply_fetch_profile(&mut fields, FetchProfile::Firefox),
        "safari" => apply_fetch_profile(&mut fields, FetchProfile::Safari),
        "curl" => apply_fetch_profile(&mut fields, FetchProfile::Curl),
        "golang" => remove_header(&mut fields, "User-Agent"),
        _ => {}
    }
    materialize_fetch_headers(fields)
}

pub(crate) fn materialize_fetch_headers(
    fields: Vec<(String, String)>,
) -> Result<ResolvedPacketFetchHeaders, PacketRequestBuildError> {
    ResolvedPacketFetchHeaders::new(
        fields
            .into_iter()
            .map(|(name, value)| PacketHeader::new(name, value.into_bytes()))
            .collect::<Result<Vec<_>, _>>()?,
    )
}

#[derive(Clone, Copy)]
pub(crate) enum FetchProfile {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Curl,
}

pub(crate) fn apply_fetch_profile(fields: &mut Vec<(String, String)>, profile: FetchProfile) {
    const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";
    const FIREFOX_UA: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0";
    const SAFARI_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15";

    match profile {
        FetchProfile::Chrome | FetchProfile::Edge => {
            set_header(
                fields,
                "Sec-CH-UA",
                if matches!(profile, FetchProfile::Chrome) {
                    "\"Not(A:Brand\";v=\"99\", \"Chromium\";v=\"133\", \"Google Chrome\";v=\"133\""
                } else {
                    "\"Not(A:Brand\";v=\"99\", \"Chromium\";v=\"133\", \"Microsoft Edge\";v=\"133\""
                },
            );
            set_header(fields, "Sec-CH-UA-Mobile", "?0");
            set_header(fields, "Sec-CH-UA-Platform", "\"Windows\"");
            set_header(fields, "DNT", "1");
            set_header(
                fields,
                "User-Agent",
                if matches!(profile, FetchProfile::Chrome) {
                    CHROME_UA
                } else {
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0"
                },
            );
            set_header(fields, "Accept-Language", "en-US,en;q=0.9");
        }
        FetchProfile::Firefox => {
            set_header(fields, "User-Agent", FIREFOX_UA);
            set_header(fields, "DNT", "1");
            set_header(fields, "Accept-Language", "en-US,en;q=0.5");
        }
        FetchProfile::Safari => {
            set_header(fields, "User-Agent", SAFARI_UA);
            set_header(fields, "Accept-Language", "en-US,en;q=0.9");
        }
        FetchProfile::Curl => {
            set_header(fields, "User-Agent", "curl/8.12.1");
            return;
        }
    }

    set_header(fields, "Sec-Fetch-Mode", "cors");
    set_header(fields, "Sec-Fetch-Dest", "empty");
    set_header(fields, "Sec-Fetch-Site", "same-origin");
    set_default_header(
        fields,
        "Priority",
        match profile {
            FetchProfile::Chrome | FetchProfile::Edge => "u=1, i",
            FetchProfile::Firefox => "u=4",
            FetchProfile::Safari => "u=3, i",
            FetchProfile::Curl => unreachable!(),
        },
    );
    set_default_header(fields, "Cache-Control", "no-cache");
    set_default_header(fields, "Pragma", "no-cache");
    set_default_header(fields, "Accept", "*/*");
}

pub(crate) fn find_header<'a>(
    fields: &'a [(String, String)],
    name: &str,
) -> Option<&'a (String, String)> {
    fields
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
}

fn set_header(fields: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some((_, current)) = fields
        .iter_mut()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
    {
        value.clone_into(current);
    } else {
        fields.push((name.to_owned(), value.to_owned()));
    }
}

fn set_default_header(fields: &mut Vec<(String, String)>, name: &str, value: &str) {
    if find_header(fields, name).is_none() {
        fields.push((name.to_owned(), value.to_owned()));
    }
}

pub(crate) fn remove_header(fields: &mut Vec<(String, String)>, name: &str) {
    fields.retain(|(candidate, _)| !candidate.eq_ignore_ascii_case(name));
}

/// Freezes a streaming request once and encodes the request head for the selected HTTP version.
///
/// # Errors
/// Returns the original template or materialization error, or an invalid HTTP head error.
pub fn materialize_stream_template_with_version(
    template: &XhttpStreamRequestTemplate,
    session_id: &str,
    random: &mut impl PacketRequestRandom,
    version: Version,
) -> Result<Request<()>, PacketRequestBuildError> {
    let frozen = template.freeze(session_id, random)?;
    let parts = materialize_stream_request(&frozen)?;
    build_streaming_http_request_observed(&parts, version, |_, _| {})
        .map_err(|()| PacketRequestBuildError::InvalidRequestPlan)
}

pub(crate) fn build_streaming_http_request_observed(
    parts: &PacketRequestParts,
    version: Version,
    mut failure: impl FnMut(&'static str, &dyn std::fmt::Debug),
) -> Result<Request<()>, ()> {
    let method =
        Method::from_bytes(parts.method().as_bytes()).map_err(|error| failure("method", &error))?;
    let uri = parts
        .absolute_uri()
        .parse::<Uri>()
        .map_err(|error| failure("uri", &error))?;
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .version(version)
        .body(())
        .map_err(|error| failure("request_builder", &error))?;
    for field in parts.headers() {
        let is_user_agent = field.name().eq_ignore_ascii_case("user-agent");
        let name = HeaderName::from_bytes(field.name().as_bytes())
            .map_err(|error| failure("header_name", &error))?;
        for value in field.values() {
            if version != Version::HTTP_11 && is_user_agent && value.is_empty() {
                continue;
            }
            request.headers_mut().append(
                name.clone(),
                HeaderValue::from_bytes(value).map_err(|error| failure("header_value", &error))?,
            );
        }
    }
    Ok(request)
}

/// Samples both endpoints using an unbiased rejection step on a CSPRNG word.
///
/// # Errors
///
/// Returns an error if the operating system cannot supply randomness.
pub fn sample_native_xmux(range: NativeXmuxRange) -> Result<u32, PacketRequestBuildError> {
    let (min, max) = range.bounds();
    if min == max {
        return Ok(min);
    }
    let width = u64::from(max - min) + 1;
    let accepted = (1u64 << 32) / width * width;
    loop {
        let mut bytes = [0; 4];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| PacketRequestRandomError::Unavailable)?;
        let sample = u64::from(u32::from_ne_bytes(bytes));
        if sample < accepted {
            let offset =
                u32::try_from(sample % width).map_err(|_| PacketRequestRandomError::Unavailable)?;
            return Ok(min + offset);
        }
    }
}
