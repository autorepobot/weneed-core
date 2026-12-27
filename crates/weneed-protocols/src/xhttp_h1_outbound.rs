// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native H1 byte streams over scoped TCP connections.

use weneed_xhttp::xhttp_client_request::XhttpClientMode;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderValue, Version, header::ACCEPT_ENCODING};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_config_adapter::{NativeXhttpHeaderLimits, StreamPlan, StreamSecurityPlan, XhttpHttpVersion, XhttpMode};

use crate::vless_raw_io::RawIo;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use weneed_xhttp::xhttp_client_request::{
    PreparedRequestSet, XhttpDownloadStream, materialize_stream_template_with_version,
    prepare_requests, resolve_fetch_headers,
};
use weneed_stream_transport::http1::{
    H1BodyFraming, H1ChunkDecoder, H1CodecLimits, H1EncodedRequest, H1HeadDecode, H1Header,
    H1RequestToEncode, decode_h1_response_head, encode_h1_request,
    encode_h1_streaming_request_head,
};
use weneed_xhttp::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, SystemPacketRequestRandom, XhttpStreamRequestTemplate,
};
use crate::{CancellationToken, PathLease};

#[path = "xhttp_h1_entries.rs"]
mod entries;
mod dedicated;
use dedicated::Dedicated;

/// A packet-up GET also owns the entire connection, even if the POSTs
/// are pooled. Finish both HTTP directions before releasing this reader.
pub(super) fn dedicated_download(reader: H1ConnectionIo) -> XhttpDownloadStream {
    Box::new(Dedicated::download(reader))
}
use entries::Entries;
pub use entries::H1StreamLease;

const CHUNK_BYTES: usize = 16 * 1024;

pub fn is_streaming(stream: &StreamPlan) -> bool {
    stream.xhttp().is_some_and(|xhttp| {
        matches!(xhttp.mode(), XhttpMode::StreamOne | XhttpMode::StreamUp)
            && xhttp
                .native()
                .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H1))
                .is_some()
    })
}

pub struct Client {
    upload: XhttpStreamRequestTemplate,
    download: Option<XhttpStreamRequestTemplate>,
    pool: Entries,
    budget: Option<(H1CodecLimits, usize)>,
    keep_alive_secs: u32,
    independent_download: bool,
}

impl Client {
    /// Prepares a native HTTP/1.1 streaming XHTTP client from `stream`.
    ///
    /// # Errors
    /// Returns a prepare error if XHTTP settings, templates, XMUX limits, or header budgets are invalid.
    pub fn prepare(stream: &StreamPlan) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let xhttp = stream.xhttp().ok_or(invalid("XHTTP settings required"))?;
        let (upload, download) = prepare_templates(xhttp, stream.security())?;
        let pool = prepare_pool(xhttp)?;
        let budget = xhttp
            .outbound_header_limits()
            .map(|limits| {
                h1_request_codec(Some(limits)).map(|codec| (codec, limits.application as usize))
            })
            .transpose()?;
        let keep_alive_secs = xhttp
            .native()
            .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H1))
            .map_or(0, |xmux| xmux.keep_alive_secs);
        Ok(Self {
            upload,
            download,
            pool,
            budget,
            keep_alive_secs,
            independent_download: stream.xhttp_download().is_some(),
        })
    }

    pub fn split(&self) -> bool {
        self.download.is_some()
    }

    /// Reserves an H1 XMUX stream lease before dialing connections.
    ///
    /// # Errors
    /// Returns a failure if the XMUX entry pool is at capacity or cannot sample entry budgets.
    pub fn admit(&self) -> Result<H1StreamLease, VlessRawFailure> {
        self.pool
            .reserve(if self.split() && !self.independent_download {
                2
            } else {
                1
            })
    }

    /// Opens an HTTP/1.1 streaming XHTTP upload and optional paired download leg.
    ///
    /// # Errors
    /// Returns a failure if ALPN validation, session generation, request encoding, I/O,
    /// cancellation, or the establishment deadline fails.
    pub async fn open(
        &self,
        io: RawIo,
        download_io: Option<RawIo>,
        mut lease: H1StreamLease,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<ClientIo, VlessRawFailure> {
        validate_alpn(&io)?;
        io.set_tcp_keepalive(self.keep_alive_secs);
        if let Some(download) = download_io.as_ref() {
            validate_alpn(download)?;
            download.set_tcp_keepalive(self.keep_alive_secs);
        }
        let session = self.session_id()?;
        let download: Option<XhttpDownloadStream> = match (&self.download, download_io) {
            (Some(template), Some(io)) => Some(Box::new(Dedicated::download(
                open_leg(
                    io,
                    template,
                    &session,
                    false,
                    || lease.submit(),
                    deadline,
                    cancel,
                    self.budget,
                )
                .await?,
            ))),
            (None, None) => None,
            _ => {
                return Err(VlessRawFailure::new(
                    VlessRawPhase::Connect,
                    VlessRawFailureKind::Internal,
                ));
            }
        };
        let upload = open_leg(
            io,
            &self.upload,
            &session,
            true,
            || lease.submit(),
            deadline,
            cancel,
            self.budget,
        )
        .await?;
        let mode = if download.is_some() { XhttpClientMode::StreamUp } else { XhttpClientMode::StreamOne };
        let mut metadata = crate::vless_raw_io::XhttpSessionMetadata::new(mode, &session, None);
        metadata.dedicated_h1 = true;
        Ok(ClientIo {
            session: metadata,
            io: Dedicated::exchange(upload, download),
            _lease: lease,
        })
    }

    /// Opens an HTTP/1.1 streaming upload leg paired with a caller-provided download opener.
    ///
    /// # Errors
    /// Returns a failure if ALPN validation, session generation, the download opener, or
    /// sending the upload request head fails.
    pub async fn open_with_download(
        &self,
        upload: RawIo,
        mut lease: H1StreamLease,
        deadline: Instant,
        cancel: &CancellationToken,
        open_download: impl AsyncFnOnce(&str) -> Result<XhttpDownloadStream, VlessRawFailure>,
    ) -> Result<ClientIo, VlessRawFailure> {
        validate_alpn(&upload)?;
        upload.set_tcp_keepalive(self.keep_alive_secs);
        let session = self.session_id()?;
        let reader = open_download(&session).await?;
        let upload = open_leg(
            upload,
            &self.upload,
            &session,
            true,
            || lease.submit(),
            deadline,
            cancel,
            self.budget,
        )
        .await?;
        let mut metadata = crate::vless_raw_io::XhttpSessionMetadata::new(
            XhttpClientMode::StreamUp, &session, None,
        );
        metadata.dedicated_h1 = true;
        Ok(ClientIo {
            session: metadata,
            io: Dedicated::exchange(upload, Some(reader)),
            _lease: lease,
        })
    }

    fn session_id(&self) -> Result<String, VlessRawFailure> {
        if self.split() {
            self.upload
                .generate_session_id(&mut SystemPacketRequestRandom::new())
                .map_err(|error| {
                    VlessRawFailure::io(VlessRawPhase::Connect, &io::Error::other(error))
                })
        } else {
            Ok(String::new())
        }
    }
}

pub struct DownloadPlan {
    template: XhttpStreamRequestTemplate,
    pool: Entries,
    budget: Option<(H1CodecLimits, usize)>,
    keep_alive_secs: u32,
}

impl DownloadPlan {
    /// Prepares an independent HTTP/1.1 XHTTP download plan.
    ///
    /// # Errors
    /// Returns a prepare error if the download mode, endpoint, headers, XMUX limits, or
    /// header budget is invalid.
    pub fn prepare(
        leg: &weneed_config_adapter::NativeXhttpDownloadPlan,
    ) -> Result<Self, VlessRawPrepareError> {
        use weneed_xhttp::xhttp_packet_request::XhttpStreamRequestKind;

        let xhttp = &leg.transport;
        let invalid = VlessRawPrepareError::Configuration;
        let kind = match xhttp.mode() {
            XhttpMode::PacketUp => XhttpStreamRequestKind::PacketDown,
            XhttpMode::StreamUp => XhttpStreamRequestKind::StreamDown,
            _ => return Err(invalid("unexpected H1 download request mode")),
        };
        let endpoint = prepare_endpoint(xhttp, &leg.security)?;
        let headers =
            resolve_fetch_headers(xhttp).map_err(|_| invalid("invalid H1 download headers"))?;
        let template = XhttpStreamRequestTemplate::from_xhttp(xhttp, kind, endpoint, headers)
            .map_err(|_| invalid("invalid H1 download request"))?;
        let keep_alive_secs = xhttp
            .native()
            .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H1))
            .map_or(0, |xmux| xmux.keep_alive_secs);
        Ok(Self {
            template,
            pool: prepare_pool(xhttp)?,
            budget: xhttp.outbound_header_limits().map(|limits| {
                h1_request_codec(Some(limits)).map(|codec| (codec, limits.application as usize))
            }).transpose()?,
            keep_alive_secs,
        })
    }

    /// Reserves a single connection lease in the download XMUX entry pool.
    ///
    /// # Errors
    /// Returns a failure if the XMUX entry pool cannot admit another stream.
    pub fn admit(&self) -> Result<H1StreamLease, VlessRawFailure> {
        self.pool.reserve(1)
    }

    /// Opens an independent HTTP/1.1 XHTTP download leg for `session`.
    ///
    /// # Errors
    /// Returns a failure if ALPN validation, request encoding, I/O, cancellation, or
    /// the establishment deadline fails.
    pub async fn open(
        &self,
        io: RawIo,
        mut lease: H1StreamLease,
        session: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<DownloadIo, VlessRawFailure> {
        io.set_tcp_keepalive(self.keep_alive_secs);
        let reader = open_leg(
            io,
            &self.template,
            session,
            false,
            || lease.submit(),
            deadline,
            cancel,
            self.budget,
        )
        .await?;
        Ok(DownloadIo {
            reader: Dedicated::download(reader),
            _lease: lease,
        })
    }
}

pub struct DownloadIo {
    reader: Dedicated,
    _lease: H1StreamLease,
}

impl AsyncRead for DownloadIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, output)
    }
}

fn prepare_templates(
    xhttp: &weneed_config_adapter::XhttpPlan,
    security: &StreamSecurityPlan,
) -> Result<
    (
        XhttpStreamRequestTemplate,
        Option<XhttpStreamRequestTemplate>,
    ),
    VlessRawPrepareError,
> {
    let invalid = VlessRawPrepareError::Configuration;
    let endpoint = prepare_endpoint(xhttp, security)?;
    let headers = resolve_fetch_headers(xhttp).map_err(|_| invalid("invalid H1 XHTTP headers"))?;
    let (_, requests) = prepare_requests(xhttp, endpoint, headers, false)
        .map_err(|_| invalid("invalid streaming H1 request"))?;
    match requests {
        PreparedRequestSet::StreamOne(upload) => Ok((upload, None)),
        PreparedRequestSet::StreamUp { upload, download } => Ok((upload, Some(download))),
        PreparedRequestSet::PacketUp { .. } => {
            Err(invalid("expected XHTTP stream-one or stream-up mode"))
        }
    }
}

pub(super) fn prepare_endpoint(
    xhttp: &weneed_config_adapter::XhttpPlan,
    security: &StreamSecurityPlan,
) -> Result<PacketHttpEndpoint, VlessRawPrepareError> {
    let invalid = VlessRawPrepareError::Configuration;
    let scheme = match security {
        StreamSecurityPlan::None => PacketHttpScheme::Http,
        StreamSecurityPlan::Tls(_) | StreamSecurityPlan::Reality(_) => PacketHttpScheme::Https,
    };
    PacketHttpEndpoint::new(scheme, xhttp.host()).map_err(|_| invalid("invalid H1 XHTTP authority"))
}

fn prepare_pool(xhttp: &weneed_config_adapter::XhttpPlan) -> Result<Entries, VlessRawPrepareError> {
    let xmux = xhttp
        .native()
        .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H1))
        .ok_or(VlessRawPrepareError::Configuration(
            "native H1 XMUX policy required",
        ))?;
    Entries::prepare(xmux)
}

pub(super) fn h1_request_codec(
    config: Option<NativeXhttpHeaderLimits>,
) -> Result<H1CodecLimits, VlessRawPrepareError> {
    let default = H1CodecLimits::default();
    let Some(limits) = config else {
        return Ok(default);
    };
    H1CodecLimits::new(
        limits.protocol as usize,
        default.max_headers(),
        default.max_body_bytes(),
        default.max_chunk_line_bytes(),
        default.max_trailer_bytes(),
        default.max_trailers(),
    ).map_err(|_| VlessRawPrepareError::Configuration("invalid native H1 header budget"))
}

#[allow(clippy::too_many_arguments, reason = "One request shares its socket, publication and deadline")]
pub(super) async fn open_leg(
    mut io: RawIo,
    template: &XhttpStreamRequestTemplate,
    session: &str,
    streaming: bool,
    submit: impl FnOnce(),
    deadline: Instant,
    cancel: &CancellationToken,
    budget: Option<(H1CodecLimits, usize)>,
) -> Result<H1ConnectionIo, VlessRawFailure> {
    validate_alpn(&io)?;
    let codec = budget.map_or_else(H1CodecLimits::default, |(codec, _)| codec);
    let (head, method) = request_head(template, session, streaming, codec)
        .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &error))?;
    if budget.is_some_and(|(_, application)| head.len().saturating_sub(2) > application) {
        let error = io::Error::new(io::ErrorKind::InvalidInput, "XHTTP maxHeaderBytes excludes the H1 request head");
        return Err(VlessRawFailure::io(VlessRawPhase::Connect, &error));
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Cancelled)),
        () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Deadline)),
        result = async { submit(); io.write_all(&head).await?; io.flush().await } => result.map_err(|error| {
            VlessRawFailure::io(VlessRawPhase::Connect, &error)
        })?,
    }
    let max_chunk_body = weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io)
        .map_or(CHUNK_BYTES, |limit| {
            weneed_xhttp::xhttp_h1_server::max_h1_chunk_body_for_record(limit).min(CHUNK_BYTES)
        });
    Ok(H1ConnectionIo::new_with_chunk_limit(io, method, streaming, max_chunk_body))
}

pub(super) fn validate_alpn(io: &RawIo) -> Result<(), VlessRawFailure> {
    if io.negotiated_alpn().is_some_and(|alpn| alpn != b"http/1.1") {
        Err(VlessRawFailure::new(
            VlessRawPhase::Connect,
            VlessRawFailureKind::ProtocolVersion,
        ))
    } else {
        Ok(())
    }
}

fn request_head(
    template: &XhttpStreamRequestTemplate,
    session: &str,
    streaming: bool,
    limits: H1CodecLimits,
) -> io::Result<(Vec<u8>, String)> {
    let mut request = materialize_stream_template_with_version(
        template,
        session,
        &mut SystemPacketRequestRandom::new(),
        Version::HTTP_11,
    )
    .map_err(io::Error::other)?;
    request
        .headers_mut()
        .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    let authority = request.uri().authority().ok_or_else(invalid_response)?;
    let path = request
        .uri()
        .path_and_query()
        .ok_or_else(invalid_response)?;
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| H1Header::new(name.as_str(), value.as_bytes().to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let request_fields = H1RequestToEncode::new(
        request.method().as_str(),
        path.as_str(),
        authority.as_str(),
        &headers,
        &[],
    );
    let head = if streaming {
        encode_h1_streaming_request_head(request_fields, limits)
    } else {
        encode_h1_request(request_fields, limits).map(H1EncodedRequest::into_bytes)
    }
    .map_err(io::Error::other)?;
    Ok((head, request.method().as_str().to_owned()))
}

enum ResponseState {
    Head,
    Chunked(H1ChunkDecoder),
    Length(usize),
    UntilEof,
    Complete,
}

pub struct ClientIo {
    pub(crate) session: crate::vless_raw_io::XhttpSessionMetadata,
    io: Dedicated,
    _lease: H1StreamLease,
}

impl ClientIo {
    pub fn network_lease(&self) -> Option<&PathLease> {
        self.io.network_lease()
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.io.preferred_write_chunk()
    }
}

impl AsyncRead for ClientIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(feature = "udp-relay")]
        if let Some(close) = &self.session.datagram_close
            && self.session.mode == XhttpClientMode::StreamUp
        {
            let closed = close.is_cancelled();
            return self.io.poll_datagram_read(cx, target, closed);
        }
        Pin::new(&mut self.io).poll_read(cx, target)
    }
}

impl AsyncWrite for ClientIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(feature = "udp-relay")]
        if self.session.datagram_close.as_ref().is_some_and(CancellationToken::is_cancelled) {
            self.io.wake_datagram_reader();
            ready!(Pin::new(&mut self.io).poll_shutdown(cx))?;
            return self.io.poll_datagram_close(cx);
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub(super) struct H1PostResponse<I> {
    pub(super) status: u16,
    /// A sound message boundary allows reuse. A body/drain error retires only
    /// this physical socket after a complete final HTTP response head.
    pub(super) connection: io::Result<I>,
    pub(super) reusable: bool,
}

enum StatusPolicy {
    RequireOk,
    RecordPost(Option<u16>),
}

pub(super) struct H1ConnectionIo<I = RawIo> {
    io: I,
    status: StatusPolicy,
    method: String,
    response: ResponseState,
    informational: u8,
    incoming: BytesMut,
    decoded: Bytes,
    outgoing: Bytes,
    max_chunk_body: usize,
    upload_closed: bool,
    reusable: bool,
    write_wakers: Arc<WriteWakers>,
}

#[derive(Default)]
struct WriteWakers {
    // The response reader can advance a buffered request while its uploader waits.
    readers_and_writers: Mutex<[Option<Waker>; 2]>,
}

impl WriteWakers {
    fn register(&self, index: usize, waker: &Waker) {
        let mut slots = self
            .readers_and_writers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(index)
            && slot.as_ref().is_none_or(|old| !old.will_wake(waker))
        {
            *slot = Some(waker.clone());
        }
    }
}

impl Wake for WriteWakers {
    fn wake(self: Arc<Self>) {
        let waiters = {
            let mut waiters = self
                .readers_and_writers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *waiters)
        };
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

impl<I> H1ConnectionIo<I> {
    pub(super) const fn preferred_write_chunk(&self) -> Option<usize> {
        if self.max_chunk_body < CHUNK_BYTES {
            Some(self.max_chunk_body)
        } else {
            None
        }
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> H1ConnectionIo<I> {
    fn new(io: I, method: String, streaming: bool) -> Self {
        Self::new_with_chunk_limit(io, method, streaming, CHUNK_BYTES)
    }

    fn new_with_chunk_limit(io: I, method: String, streaming: bool, max_chunk_body: usize) -> Self {
        Self {
            io,
            method,
            response: ResponseState::Head,
            status: StatusPolicy::RequireOk,
            informational: 0,
            incoming: BytesMut::new(),
            decoded: Bytes::new(),
            outgoing: Bytes::new(),
            max_chunk_body: max_chunk_body.clamp(1, CHUNK_BYTES),
            upload_closed: !streaming,
            reusable: false,
            write_wakers: Arc::new(WriteWakers::default()),
        }
    }

    pub(super) async fn finish_post(io: I, method: String, timeout: Duration) -> io::Result<H1PostResponse<I>> {
        let mut response = Self::new(io, method, false);
        response.status = StatusPolicy::RecordPost(None);
        let drain = tokio::time::timeout(timeout, async {
            let mut remaining = H1CodecLimits::default().max_body_bytes();
            let mut buffer = [0; 4096];
            loop {
                let count = response.read(&mut buffer).await?;
                if count == 0 { break; }
                remaining = remaining.checked_sub(count).ok_or_else(invalid_response)?;
            }
            if !response.incoming.is_empty() {
                return Err(invalid_response());
            }
            Ok(())
        }).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        let StatusPolicy::RecordPost(Some(status)) = response.status else {
            return Err(drain.err().unwrap_or_else(invalid_response));
        };
        Ok(H1PostResponse {
            status,
            reusable: drain.is_ok() && response.reusable,
            connection: drain.map(|()| response.io),
        })
    }

    fn poll_wire_upload(&mut self, cx: &mut Context<'_>, waiter: usize) -> Poll<io::Result<()>> {
        if self.outgoing.is_empty() {
            return Poll::Ready(Ok(()));
        }
        self.write_wakers.register(waiter, cx.waker());
        let wake = Waker::from(Arc::clone(&self.write_wakers));
        let mut cx = Context::from_waker(&wake);
        while !self.outgoing.is_empty() {
            let write = Pin::new(&mut self.io).poll_write(&mut cx, &self.outgoing);
            let sent = ready!(poll_socket_result(write, &cx))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.outgoing.advance(sent);
        }
        Poll::Ready(Ok(()))
    }

    fn decode_response(&mut self) -> io::Result<()> {
        loop {
            match &mut self.response {
                ResponseState::Head => {
                    let limits = H1CodecLimits::default();
                    let decoded = decode_h1_response_head(&self.incoming, &self.method, limits)
                        .map_err(io::Error::other)?;
                    let H1HeadDecode::Complete { head, consumed } = decoded else {
                        break;
                    };
                    self.incoming.advance(consumed);
                    if (100..200).contains(&head.status()) {
                        self.informational = self.informational.saturating_add(1);
                        if self.informational > 16 {
                            return Err(invalid_response());
                        }
                        continue;
                    }
                    match &mut self.status {
                        StatusPolicy::RecordPost(status) => *status = Some(head.status()),
                        StatusPolicy::RequireOk if head.status() != 200 => {
                            return Err(io::Error::new(io::ErrorKind::InvalidData,
                                weneed_transport_core::PacketSendError::BadStatus(head.status())));
                        }
                        StatusPolicy::RequireOk => {}
                    }
                    if head.headers().iter().any(|header| {
                        header.name().eq_ignore_ascii_case("content-encoding")
                            && !header.value().eq_ignore_ascii_case(b"identity")
                    }) {
                        return Err(invalid_response());
                    }
                    self.reusable = head.keep_alive()
                        && head.framing() != H1BodyFraming::CloseDelimited;
                    self.response = match head.framing() {
                        H1BodyFraming::Chunked => {
                            ResponseState::Chunked(H1ChunkDecoder::new_streaming(limits))
                        }
                        H1BodyFraming::ContentLength(bytes) => ResponseState::Length(bytes),
                        H1BodyFraming::CloseDelimited => ResponseState::UntilEof,
                        H1BodyFraming::None => ResponseState::Complete,
                    };
                }
                ResponseState::Chunked(decoder) => {
                    let mut chunk = Vec::new();
                    let progress = decoder
                        .decode(&self.incoming, &mut chunk)
                        .map_err(io::Error::other)?;
                    self.incoming.advance(progress.consumed());
                    self.decoded = Bytes::from(chunk);
                    if progress.is_complete() {
                        self.response = ResponseState::Complete;
                    }
                    break;
                }
                ResponseState::Length(remaining) => {
                    let bytes = (*remaining).min(self.incoming.len());
                    self.decoded = self.incoming.split_to(bytes).freeze();
                    *remaining -= bytes;
                    if *remaining == 0 {
                        self.response = ResponseState::Complete;
                    }
                    break;
                }
                ResponseState::UntilEof => {
                    self.decoded = std::mem::take(&mut self.incoming).freeze();
                    break;
                }
                ResponseState::Complete => break,
            }
        }
        Ok(())
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> AsyncRead for H1ConnectionIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Poll::Ready(result) = self.poll_wire_upload(cx, 0) {
            result?;
        }
        if target.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.decoded.is_empty() {
                let bytes = self.decoded.len().min(target.remaining());
                if let Some(prefix) = self.decoded.get(..bytes) {
                    target.put_slice(prefix);
                    self.decoded.advance(bytes);
                    return Poll::Ready(Ok(()));
                }
            }
            self.decode_response()?;
            if !self.decoded.is_empty() {
                continue;
            }
            if matches!(self.response, ResponseState::Complete) {
                return Poll::Ready(Ok(()));
            }
            let mut bytes = [0_u8; CHUNK_BYTES];
            let mut source = ReadBuf::new(&mut bytes);
            let read = Pin::new(&mut self.io).poll_read(cx, &mut source);
            ready!(poll_socket_result(read, cx))?;
            if source.filled().is_empty() {
                return Poll::Ready(if matches!(self.response, ResponseState::UntilEof) {
                    self.response = ResponseState::Complete;
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.incoming.extend_from_slice(source.filled());
        }
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> AsyncWrite for H1ConnectionIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.upload_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_wire_upload(cx, 1))?;
        let bytes = input.len().min(self.max_chunk_body);
        if bytes == 0 {
            return Poll::Ready(Ok(0));
        }
        let Some(chunk) = input.get(..bytes) else {
            return Poll::Ready(Ok(0));
        };
        let mut frame = format!("{bytes:X}\r\n").into_bytes();
        frame.extend_from_slice(chunk);
        frame.extend_from_slice(b"\r\n");
        self.outgoing = Bytes::from(frame);
        if let Poll::Ready(result) = self.poll_wire_upload(cx, 1) {
            result?;
        }
        Poll::Ready(Ok(bytes))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_wire_upload(cx, 1))?;
        let flush = Pin::new(&mut self.io).poll_flush(cx);
        poll_socket_result(flush, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.upload_closed {
            ready!(self.poll_wire_upload(cx, 1))?;
            self.outgoing = Bytes::from_static(b"0\r\n\r\n");
            self.upload_closed = true;
        }
        self.poll_flush(cx)
    }
}

fn poll_socket_result<T>(result: Poll<io::Result<T>>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    if let Poll::Ready(Err(error)) = &result
        && let Some(code) = error.raw_os_error()
    {
        // WinSock's WSAEINTR is not mapped to ErrorKind::Interrupted on every toolchain.
        const WSAEINTR: i32 = 10004;
        if error.kind() == io::ErrorKind::Interrupted || (cfg!(windows) && code == WSAEINTR) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
    }
    result
}

fn invalid_response() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid H1 stream-one envelope")
}

#[cfg(test)]
#[path = "unit_tests/native_xhttp_h1_wire_tests.rs"]
mod wire_tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_retirement.rs"]
pub(crate) mod retirement_tests;

#[cfg(test)]
#[path = "unit_tests/native_xhttp_h1_server_lifetime.rs"]
mod server_lifetime_tests;
