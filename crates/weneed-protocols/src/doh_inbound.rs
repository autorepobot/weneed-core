// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNS-over-HTTP framing and request admission shared by HTTP listeners.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, EXPECT, HeaderName};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use weneed_config_adapter::NativeDohInboundPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Network;

use weneed_platform_net::prefixed_io::PrefixedIo;
use weneed_stream_transport::proxy_protocol::ClientProvenance;
use weneed_dns::tun_dns::{MAX_DNS_MESSAGE, TunDns, TunDnsReply};
use weneed_stream_transport::http1::{
    H1BodyFraming, H1ChunkDecoder, H1CodecError, H1CodecLimits, H1HeadDecode, H1Header,
    H1RequestHead, H1ResponseToEncode, decode_h1_request_head, encode_h1_response,
};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MEDIA_TYPE: &str = "application/dns-message";
pub const HEADER_LIMIT: usize = 96 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
fn h1_limits() -> Result<H1CodecLimits, StatusCode> {
    H1CodecLimits::new(HEADER_LIMIT, 128, MAX_DNS_MESSAGE, 4096, 8192, 32)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Clone)]
pub struct DohConnection {
    pub service: TunDns,
    pub plan: Arc<NativeDohInboundPlan>,
    pub peer: SocketAddr,
    pub provenance: ClientProvenance,
    pub port: u16,
    pub network: Network,
    pub request_timeout: Duration,
    pub stop: CancellationToken,
    pub certificate: weneed_tls_certs::tls_client_auth::ClientCertificateAdmission,
    #[cfg(unix)]
    pub unix_live_acl:
        Option<Arc<(weneed_platform_net::listener_socket::UnixAclAnchor, std::path::PathBuf)>>,
}

enum Input {
    Get(Vec<u8>),
    Post,
}

impl DohConnection {
    fn input(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Result<Input, StatusCode> {
        if path != self.plan.path() {
            return Err(StatusCode::NOT_FOUND);
        }
        match *method {
            Method::GET => {
                let query = query.ok_or(StatusCode::BAD_REQUEST)?;
                let mut values = query
                    .split('&')
                    .filter_map(|field| field.strip_prefix("dns="));
                let text = values.next().ok_or(StatusCode::BAD_REQUEST)?;
                if values.next().is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                if text.len() > MAX_DNS_MESSAGE / 3 * 4 {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                Base64UrlUnpadded::decode_vec(text)
                    .map(Input::Get)
                    .map_err(|_| StatusCode::BAD_REQUEST)
            }
            Method::POST => {
                if query.is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let mut values = headers.get_all(CONTENT_TYPE).iter();
                let accepted = values.next().is_some_and(|value| {
                    value
                        .to_str()
                        .is_ok_and(|value| value.trim().eq_ignore_ascii_case(MEDIA_TYPE))
                });
                if !accepted || values.next().is_some() {
                    return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                }
                Ok(Input::Post)
            }
            _ => Err(StatusCode::METHOD_NOT_ALLOWED),
        }
    }

    fn client_source(&self, headers: &HeaderMap) -> (Option<SocketAddr>, bool) {
        resolve_doh_client_source(
            self.provenance,
            &self.plan,
            headers,
            #[cfg(unix)]
            self.unix_live_acl.as_deref(),
        )
    }

    fn loop_servfail_reply(&self, query: &[u8]) -> Option<Vec<u8>> {
        let qname = weneed_dns::config_driven_dns::loop_guard::extract_dns_wire_qname(query)?;
        let target_dst = SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            self.port,
        );
        if weneed_dns::config_driven_dns::loop_guard::any_active_inbound_loop(
            &qname,
            self.network == Network::Udp,
            self.peer,
            target_dst,
        ) {
            return weneed_dns::config_driven_dns::loop_guard::build_dns_servfail_reply(query);
        }
        None
    }

    async fn resolve(&self, headers: &HeaderMap, query: &[u8]) -> Option<TunDnsReply> {
        if !self.certificate.allows_request() {
            return None;
        }
        let (source, rewritten) = self.client_source(headers);
        self.service
            .answer_stream_message_with_rewrite(
                source,
                self.port,
                self.network,
                query,
                &self.stop,
                rewritten,
            )
            .await
    }

    pub async fn h1<T: AsyncRead + AsyncWrite + Unpin>(&self, mut io: T) {
        let decoded = tokio::select! {
            biased;
            () = self.stop.cancelled() => return,
            result = tokio::time::timeout(self.request_timeout, self.h1_request(&mut io)) => result,
        };
        let (headers, query) = match decoded {
            Ok(Ok(message)) => message,
            Ok(Err(status)) => {
                self.write_h1(&mut io, status, None).await;
                return;
            }
            Err(_) => return,
        };
        if !valid_dns_payload(&query) {
            self.write_h1(&mut io, StatusCode::BAD_REQUEST, None).await;
            return;
        }
        if let Some(servfail) = self.loop_servfail_reply(&query) {
            self.write_h1_raw(&mut io, StatusCode::OK, &servfail).await;
            return;
        }
        if let Some(reply) = self.resolve(&headers, &query).await {
            self.write_h1(&mut io, StatusCode::OK, Some(reply)).await;
        }
    }

    async fn h1_request<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut T,
    ) -> Result<(HeaderMap, Vec<u8>), StatusCode> {
        let (head, buffered) = read_h1_head(io).await?;
        let target = head.target();
        if !target.starts_with('/') || target.contains('#') {
            return Err(StatusCode::BAD_REQUEST);
        }
        let (path, query) = target
            .split_once('?')
            .map_or((target, None), |(path, query)| (path, Some(query)));
        let method =
            Method::from_bytes(head.method().as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let mut headers = HeaderMap::new();
        for field in head.headers() {
            let name = HeaderName::from_bytes(field.name().as_bytes())
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            let value =
                HeaderValue::from_bytes(field.value()).map_err(|_| StatusCode::BAD_REQUEST)?;
            headers.append(name, value);
        }
        let input = self.input(&method, path, query, &headers)?;
        let query = match input {
            Input::Get(bytes) => {
                if !matches!(
                    head.framing(),
                    H1BodyFraming::None | H1BodyFraming::ContentLength(0)
                ) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                bytes
            }
            Input::Post => {
                if let Some(expect) = headers.get(EXPECT) {
                    if !expect.as_bytes().eq_ignore_ascii_case(b"100-continue") {
                        return Err(StatusCode::EXPECTATION_FAILED);
                    }
                    io.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                        .await
                        .map_err(|_| StatusCode::BAD_REQUEST)?;
                    io.flush().await.map_err(|_| StatusCode::BAD_REQUEST)?;
                }
                read_h1_body(io, head.framing(), buffered).await?
            }
        };
        Ok((headers, query))
    }

    async fn write_h1<T: AsyncWrite + Unpin>(
        &self,
        io: &mut T,
        status: StatusCode,
        reply: Option<TunDnsReply>,
    ) {
        let Ok(cache_control) = H1Header::new("Cache-Control", b"no-store".to_vec()) else {
            return;
        };
        let mut headers = vec![cache_control];
        if reply.is_some() {
            let Ok(content_type) = H1Header::new("Content-Type", MEDIA_TYPE.as_bytes()) else {
                return;
            };
            headers.push(content_type);
        }
        if status == StatusCode::METHOD_NOT_ALLOWED {
            let Ok(allow) = H1Header::new("Allow", b"GET, POST".to_vec()) else {
                return;
            };
            headers.push(allow);
        }
        let payload = reply
            .as_ref()
            .map_or(&[][..], |reply| reply.bytes.as_slice());
        let Ok(limits) = h1_limits() else {
            return;
        };
        let encoded = H1ResponseToEncode::new(status.as_u16(), &headers, payload, true);
        let Ok(bytes) = encode_h1_response(encoded, limits) else {
            return;
        };
        let write = async {
            if let Some(reply) = reply {
                self.service.write_response(io, reply.scope, &bytes).await?;
            } else {
                io.write_all(&bytes).await?;
                io.flush().await?;
            }
            io.shutdown().await
        };
        tokio::select! {
            biased;
            () = self.stop.cancelled() => {}
            _ = tokio::time::timeout(self.request_timeout, write) => {}
        }
    }

    async fn write_h1_raw<T: AsyncWrite + Unpin>(
        &self,
        io: &mut T,
        status: StatusCode,
        payload: &[u8],
    ) {
        let Ok(cache_control) = H1Header::new("Cache-Control", b"no-store".to_vec()) else {
            return;
        };
        let Ok(content_type) = H1Header::new("Content-Type", MEDIA_TYPE.as_bytes()) else {
            return;
        };
        let headers = vec![cache_control, content_type];
        let Ok(limits) = h1_limits() else {
            return;
        };
        let encoded = H1ResponseToEncode::new(status.as_u16(), &headers, payload, true);
        let Ok(bytes) = encode_h1_response(encoded, limits) else {
            return;
        };
        let write = async {
            io.write_all(&bytes).await?;
            io.flush().await?;
            io.shutdown().await
        };
        tokio::select! {
            biased;
            () = self.stop.cancelled() => {}
            _ = tokio::time::timeout(self.request_timeout, write) => {}
        }
    }

    pub async fn h2<T: AsyncRead + AsyncWrite + Unpin>(&self, io: T) {
        let accept = h2::server::Builder::new()
            .max_header_list_size(u32::try_from(HEADER_LIMIT).unwrap_or(u32::MAX))
            .max_concurrent_streams(u32::try_from(self.service.max_requests()).unwrap_or(u32::MAX))
            .handshake(io);
        let ready = tokio::select! {
            biased;
            () = self.stop.cancelled() => return,
            result = tokio::time::timeout(self.request_timeout, accept) => result,
        };
        let Ok(Ok(mut parent)) = ready else { return };
        let mut streams = JoinSet::new();
        let idle = tokio::time::sleep(IDLE_TIMEOUT);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                biased;
                () = self.stop.cancelled() => break,
                () = &mut idle, if streams.is_empty() => break,
                _ = streams.join_next(), if !streams.is_empty() => {
                    idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                }
                accepted = parent.accept() => {
                    let Some(Ok((request, mut response))) = accepted else { break };
                    if !self.certificate.allows_request() {
                        response.send_reset(h2::Reason::REFUSED_STREAM);
                        parent.graceful_shutdown();
                        continue;
                    }
                    let service = self.clone();
                    streams.spawn(async move { service.h2_exchange(request, response).await; });
                }
            }
        }
        streams.shutdown().await;
    }

    async fn h2_exchange(
        &self,
        request: Request<h2::RecvStream>,
        mut response: h2::server::SendResponse<Bytes>,
    ) {
        let (head, mut recv) = request.into_parts();
        let input = match self.input(
            &head.method,
            head.uri.path(),
            head.uri.query(),
            &head.headers,
        ) {
            Ok(input) => input,
            Err(status) => {
                let _ = send_h2(&mut response, status, Vec::new());
                return;
            }
        };
        let result = tokio::time::timeout(
            self.request_timeout,
            read_h2_body(&mut recv, &head.headers, input),
        )
        .await;
        let query = match result {
            Ok(Ok(bytes)) if valid_dns_payload(&bytes) => bytes,
            Ok(Ok(_)) => {
                let _ = send_h2(&mut response, StatusCode::BAD_REQUEST, Vec::new());
                return;
            }
            Ok(Err(status)) => {
                let _ = send_h2(&mut response, status, Vec::new());
                return;
            }
            Err(_) => {
                response.send_reset(h2::Reason::CANCEL);
                return;
            }
        };
        if let Some(servfail) = self.loop_servfail_reply(&query) {
            let _ = send_h2(&mut response, StatusCode::OK, servfail);
            return;
        }
        let answer = tokio::select! {
            biased;
            () = self.stop.cancelled() => return,
            _ = poll_fn(|cx| response.poll_reset(cx)) => return,
            answer = self.resolve(&head.headers, &query) => answer,
        };
        if let Some(reply) = answer
            && self
                .service
                .publish_response(reply.scope, || {
                    send_h2(&mut response, StatusCode::OK, reply.bytes)
                })
                .is_some_and(|sent| sent)
        {
            return;
        }
        response.send_reset(h2::Reason::CANCEL);
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub async fn h3_exchange(&self, mut request: weneed_h3_transport::server::H3Request) {
        use std::future::Future;
        use std::task::Poll;

        let headers = request.request().headers().clone();
        let uri = request.request().uri();
        let input = self.input(
            request.request().method(),
            uri.path(),
            uri.query(),
            &headers,
        );
        let stopped = request.stopped();
        let exchange = async {
            let received = match input {
                Ok(input) => read_h3_body(&mut request, &headers, input).await,
                Err(status) => Err(status),
            };
            let (status, reply, raw_body) = match received {
                Ok(query) if valid_dns_payload(&query) => {
                    if let Some(servfail) = self.loop_servfail_reply(&query) {
                        (StatusCode::OK, None, Some(servfail))
                    } else {
                        let Some(reply) = self.resolve(&headers, &query).await else {
                            return;
                        };
                        (StatusCode::OK, Some(reply), None)
                    }
                }
                Ok(_) => (StatusCode::BAD_REQUEST, None, None),
                Err(status) => (status, None, None),
            };
            let (body, scope) = if let Some(raw) = raw_body {
                (raw, None)
            } else {
                reply.map_or((Vec::new(), None), |reply| (reply.bytes, Some(reply.scope)))
            };
            if scope.is_none() {
                // Rejected request envelopes can still have a body in flight.
                request.split_io().0.stop();
            }
            let Ok(head) = response_head(status, body.len()) else {
                return;
            };
            let write = async {
                request.send_response_head(head).await?;
                if !body.is_empty() {
                    request.send_data(Bytes::from(body)).await?;
                }
                request.submit_response_fin().await
            };
            if let Some(scope) = scope {
                tokio::pin!(write);
                let _ = poll_fn(|cx| {
                    self.service
                        .publish_response(scope, || write.as_mut().poll(cx).map(Some))
                        .unwrap_or(Poll::Ready(None))
                })
                .await;
            } else {
                let _ = write.await;
            }
        };
        tokio::select! {
            biased;
            () = self.stop.cancelled() => {},
            _ = stopped => {},
            _ = tokio::time::timeout(self.request_timeout, exchange) => {},
        }
    }
}

fn valid_dns_payload(query: &[u8]) -> bool {
    (12..=MAX_DNS_MESSAGE).contains(&query.len())
        && query.get(2).is_some_and(|flags| flags & 0x80 == 0)
}

fn response_head(status: StatusCode, length: usize) -> Result<Response<()>, http::Error> {
    let mut head = Response::builder()
        .status(status)
        .header(CACHE_CONTROL, "no-store")
        .header(CONTENT_LENGTH, length);
    if length != 0 {
        head = head.header(CONTENT_TYPE, MEDIA_TYPE);
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        head = head.header(ALLOW, "GET, POST");
    }
    head.body(())
}

fn send_h2(
    send: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    body: Vec<u8>,
) -> bool {
    let Ok(head) = response_head(status, body.len()) else {
        return false;
    };
    let Ok(mut stream) = send.send_response(head, body.is_empty()) else {
        return false;
    };
    body.is_empty() || stream.send_data(Bytes::from(body), true).is_ok()
}

async fn read_h2_body(
    reader: &mut h2::RecvStream,
    headers: &HeaderMap,
    input: Input,
) -> Result<Vec<u8>, StatusCode> {
    let (maximum, expected) = body_limits(headers, &input)?;
    let mut bytes = Vec::new();
    while let Some(frame) = reader.data().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        append_request_data(&mut bytes, &frame, maximum)?;
        reader
            .flow_control()
            .release_capacity(frame.len())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    finish_request_body(input, bytes, expected)
}

#[cfg(feature = "transport-xhttp-h3")]
async fn read_h3_body(
    request: &mut weneed_h3_transport::server::H3Request,
    headers: &HeaderMap,
    input: Input,
) -> Result<Vec<u8>, StatusCode> {
    let (maximum, expected) = body_limits(headers, &input)?;
    let mut bytes = Vec::new();
    let (reader, _) = request.split_io();
    while let Some(chunk) = reader
        .recv_chunk()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        append_request_data(&mut bytes, &chunk, maximum)?;
    }
    reader.end().await.map_err(|_| StatusCode::BAD_REQUEST)?;
    finish_request_body(input, bytes, expected)
}

fn body_limits(headers: &HeaderMap, input: &Input) -> Result<(usize, Option<usize>), StatusCode> {
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let expected = lengths
        .next()
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|text| text.parse::<usize>().ok())
                .ok_or(StatusCode::BAD_REQUEST)
        })
        .transpose()?;
    if lengths.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let maximum = if matches!(input, Input::Get(_)) {
        0
    } else {
        MAX_DNS_MESSAGE
    };
    if expected.is_some_and(|count| count > maximum) {
        return Err(body_size_status(maximum));
    }
    Ok((maximum, expected))
}

fn append_request_data(bytes: &mut Vec<u8>, data: &[u8], maximum: usize) -> Result<(), StatusCode> {
    if bytes.len().saturating_add(data.len()) > maximum {
        return Err(body_size_status(maximum));
    }
    bytes.extend_from_slice(data);
    Ok(())
}

fn body_size_status(maximum: usize) -> StatusCode {
    if maximum == 0 {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::PAYLOAD_TOO_LARGE
    }
}

fn finish_request_body(
    input: Input,
    bytes: Vec<u8>,
    expected: Option<usize>,
) -> Result<Vec<u8>, StatusCode> {
    if expected.is_some_and(|count| bytes.len() != count) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(match input {
        Input::Get(bytes) => bytes,
        Input::Post => bytes,
    })
}

fn codec_status(error: H1CodecError) -> StatusCode {
    match error {
        H1CodecError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        H1CodecError::HeadTooLarge | H1CodecError::TooManyHeaders => {
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        }
        _ => StatusCode::BAD_REQUEST,
    }
}

async fn read_h1_head<T: AsyncRead + Unpin>(
    io: &mut T,
) -> Result<(H1RequestHead, Vec<u8>), StatusCode> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = io
            .read(&mut chunk)
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if count == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let search_from = bytes.len().saturating_sub(3);
        let Some(slice) = chunk.get(..count) else {
            return Err(StatusCode::BAD_REQUEST);
        };
        bytes.extend_from_slice(slice);
        if bytes.len() >= HEADER_LIMIT
            || bytes
                .get(search_from..)
                .is_some_and(|tail| tail.windows(4).any(|bytes| bytes == b"\r\n\r\n"))
        {
            let limits = h1_limits()?;
            return match decode_h1_request_head(&bytes, limits).map_err(codec_status)? {
                H1HeadDecode::Complete { head, consumed } => Ok((head, bytes.split_off(consumed))),
                H1HeadDecode::Incomplete => Err(StatusCode::BAD_REQUEST),
            };
        }
    }
}

async fn read_h1_body<T: AsyncRead + Unpin>(
    io: &mut T,
    framing: H1BodyFraming,
    buffered: Vec<u8>,
) -> Result<Vec<u8>, StatusCode> {
    match framing {
        H1BodyFraming::ContentLength(length) => {
            let mut bytes = buffered;
            let buffered = bytes.len().min(length);
            bytes.resize(length, 0);
            let Some(tail) = bytes.get_mut(buffered..) else {
                return Err(StatusCode::BAD_REQUEST);
            };
            io.read_exact(tail)
                .await
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            Ok(bytes)
        }
        H1BodyFraming::Chunked => {
            let limits = h1_limits()?;
            let mut decoder = H1ChunkDecoder::new(limits);
            let mut bytes = Vec::new();
            let mut state = decoder
                .decode(&buffered, &mut bytes)
                .map_err(codec_status)?;
            let mut chunk = [0; 4096];
            while !state.is_complete() {
                let count = io
                    .read(&mut chunk)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if count == 0 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let Some(slice) = chunk.get(..count) else {
                    return Err(StatusCode::BAD_REQUEST);
                };
                state = decoder
                    .decode(slice, &mut bytes)
                    .map_err(codec_status)?;
            }
            Ok(bytes)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

/// Peeks the initial bytes of `io` to detect the HTTP/2 connection preface while preserving read bytes.
///
/// # Errors
///
/// Returns [`io::Error`] if reading from `io` fails or hits EOF before completing the prefix check.
pub async fn detect_h2<T: AsyncRead + Unpin>(
    mut io: T,
) -> io::Result<(bool, PrefixedIo<T>)> {
    let mut prefix = [0; PREFACE.len()];
    let mut offset = 0;
    while offset < PREFACE.len() {
        let Some(dst) = prefix.get_mut(offset..) else {
            break;
        };
        let count = io.read(dst).await?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        offset = offset.saturating_add(count).min(PREFACE.len());
        if prefix.get(..offset) != PREFACE.get(..offset) {
            break;
        }
    }
    let h2 = prefix == PREFACE;
    let buffered = prefix.get(..offset).unwrap_or(&[]);
    Ok((
        h2,
        PrefixedIo {
            io,
            prefix: Bytes::copy_from_slice(buffered),
        },
    ))
}

fn resolve_doh_client_source(
    provenance: ClientProvenance,
    plan: &NativeDohInboundPlan,
    headers: &HeaderMap,
    #[cfg(unix)] unix_live_acl: Option<&(weneed_platform_net::listener_socket::UnixAclAnchor, std::path::PathBuf)>,
) -> (Option<SocketAddr>, bool) {
    let base_rewritten = provenance.is_source_rewritten();
    match provenance {
        ClientProvenance::UnverifiedProxy => return (None, true),
        ClientProvenance::UnixLocal { verified_fs } => {
            if !verified_fs || !plan.trusts_unix() {
                return (None, false);
            }
            #[cfg(unix)]
            if let Some(live) = unix_live_acl
                && !live.0.verify_runtime(&live.1)
            {
                return (None, true);
            }
        }
        ClientProvenance::Direct(addr) => {
            if !plan.is_trusted_proxy(addr.ip().to_canonical()) {
                return (Some(addr), false);
            }
        }
        ClientProvenance::ProxyAsserted { src: addr, .. } => {
            if !plan.is_trusted_proxy(addr.ip().to_canonical()) {
                return (Some(addr), true);
            }
        }
    }
    let Some(proxies) = plan.trusted_proxies() else {
        return (None, base_rewritten);
    };
    let lines: Vec<&[u8]> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    let resolved = weneed_stream_transport::proxy_protocol::strip_trusted_xff_right_to_left(
        proxies,
        lines.into_iter(),
    )
    .map(|ip| SocketAddr::new(ip, 0));
    (resolved, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn doh_client_source_marks_proxy_protocol_and_xff_as_source_rewritten() {
        let json = r#"{
            "inbound": [
                {
                    "tag": "doh-in",
                    "protocol": "dns",
                    "listen": {"address": "127.0.0.1", "port": 8053},
                    "settings": {
                        "mode": "doh",
                        "path": "/dns-query",
                        "trustedXForwardedFor": ["10.0.0.0/8"]
                    }
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}]
        }"#;
        let config = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let plan = match config.dns_inbounds()[0].transport() {
            weneed_config_adapter::NativeDnsInboundTransport::Doh(plan) => plan,
            other => panic!("expected DoH inbound, got {other:?}"),
        };
        let empty = HeaderMap::new();

        // Direct untrusted peer: NOT rewritten.
        let direct_peer = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 40000));
        let (src, rewritten) = resolve_doh_client_source(
            ClientProvenance::Direct(direct_peer),
            plan,
            &empty,
            #[cfg(unix)]
            None,
        );
        assert_eq!(src, Some(direct_peer));
        assert!(!rewritten);

        // PROXY protocol asserted peer (non-trusted proxy): MUST be marked source_rewritten = true.
        let proxy_src = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 20), 40001));
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, 8053));
        let (src, rewritten) = resolve_doh_client_source(
            ClientProvenance::ProxyAsserted { src: proxy_src, dst },
            plan,
            &empty,
            #[cfg(unix)]
            None,
        );
        assert_eq!(src, Some(proxy_src));
        assert!(rewritten);

        // Unverified PROXY (UNKNOWN / LOCAL): MUST return (None, true).
        let (src, rewritten) = resolve_doh_client_source(
            ClientProvenance::UnverifiedProxy,
            plan,
            &empty,
            #[cfg(unix)]
            None,
        );
        assert_eq!(src, None);
        assert!(rewritten);

        // Trusted proxy with X-Forwarded-For: rewritten = true with extracted client IP.
        let trusted_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000));
        let mut xff = HeaderMap::new();
        xff.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.77"));
        let (src, rewritten) = resolve_doh_client_source(
            ClientProvenance::Direct(trusted_peer),
            plan,
            &xff,
            #[cfg(unix)]
            None,
        );
        assert_eq!(src, Some(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 77), 0))));
        assert!(rewritten);
    }
}
