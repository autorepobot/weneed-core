// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native XHTTP streams over a pooled H2 connection.

use weneed_xhttp::xhttp_client_request::XhttpClientMode;
use crate::xhttp_post_response::{FinalResponse, Half as FinalHalf};
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use h2::SendStream;
use h2::client::ResponseFuture;
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use weneed_config_adapter::{
    Int32Range, NativeXhttpPlan, OutboundHandlerPlan, StreamPlan, XhttpHttpVersion, XhttpMode,
};

use super::{
    PacketRedial, ParentPool, Reservation, ResponseReader, Security, SlotKind, map_h2_io_error,
    map_h2_send_closed, materialize, open_download, prepare_template,
};
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{VlessRawFailure, VlessRawPhase};
use weneed_xhttp::xhttp_client_request::{
    PreparedRequestSet, XhttpDownloadStream, prepare_requests, resolve_fetch_headers,
};
use weneed_xhttp::xhttp_packet_request::{
    PacketHttpEndpoint, PacketRequestTemplate, SystemPacketRequestRandom, XhttpStreamRequestKind,
    XhttpStreamRequestTemplate,
};
use crate::{CancellationToken, PathLease};

#[path = "xhttp_h2_packet_outbound.rs"]
mod packet;

#[cfg(test)]
#[path = "unit_tests/xhttp_packet_data_tests.rs"]
mod packet_data_tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_upload_reset_tests.rs"]
mod upload_reset_tests;

const UPLOAD_CHUNK: usize = 16 * 1024;
const RESPONSE_LIMIT: usize = 64 * 1024;
const DEFAULT_PIPELINE_DEPTH: NonZeroUsize = NonZeroUsize::MIN.saturating_add(29);

pub fn uses_native_upload(outbound: &OutboundHandlerPlan) -> bool {
    let Some(stream) = outbound.stream() else {
        return false;
    };
    if !crate::vless_raw_native::supports_xhttp_upload(outbound) {
        return false;
    }
    let Some(main) = stream.xhttp() else {
        return false;
    };
    if main
        .native()
        .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H2))
        .is_none()
    {
        return false;
    }
    if main.mode() == XhttpMode::StreamOne {
        return true;
    }
    if !matches!(main.mode(), XhttpMode::StreamUp | XhttpMode::PacketUp) {
        return false;
    }
    let Some(leg) = stream.xhttp_download() else {
        return true;
    };
    matches!(
        leg.transport.native(),
        Some(NativeXhttpPlan::Negotiated { .. } | NativeXhttpPlan::Outbound { .. })
    )
}

pub struct UploadPlan {
    template: UploadTemplate,
    pub pool: ParentPool,
    shared_download: Option<XhttpStreamRequestTemplate>,
}

enum UploadTemplate {
    Duplex(XhttpStreamRequestTemplate),
    Stream(XhttpStreamRequestTemplate),
    Packet {
        template: Arc<PacketRequestTemplate>,
        max_payload: usize,
        interval: Int32Range,
        depth: NonZeroUsize,
    },
}

impl UploadPlan {
    /// Prepares a native HTTP/2 XHTTP upload plan (stream-one, stream-up, or packet-up).
    ///
    /// # Errors
    /// Returns a prepare error if XHTTP settings, security, templates, or XMUX limits are invalid.
    pub fn prepare(stream: &StreamPlan) -> Result<Self, VlessRawPrepareError> {
        let xhttp = stream.xhttp().ok_or(VlessRawPrepareError::Configuration(
            "XHTTP/H2 settings required",
        ))?;
        let security = Security::prepare(stream.security())?;
        let invalid = VlessRawPrepareError::Configuration;
        let template = if xhttp.mode() == XhttpMode::StreamOne {
            UploadTemplate::Duplex(prepare_template(
                xhttp,
                security,
                XhttpStreamRequestKind::StreamOneUpload,
            )?)
        } else if xhttp.mode() == XhttpMode::StreamUp {
            UploadTemplate::Stream(prepare_template(
                xhttp,
                security,
                XhttpStreamRequestKind::StreamUpUpload,
            )?)
        } else {
            let headers = resolve_fetch_headers(xhttp)
                .map_err(|_| invalid("invalid XHTTP/H2 packet headers"))?;
            let endpoint = PacketHttpEndpoint::new(security.scheme(), xhttp.host())
                .map_err(|_| invalid("invalid XHTTP/H2 packet authority"))?;
            let (_, requests) = prepare_requests(xhttp, endpoint, headers, false)
                .map_err(|_| invalid("invalid XHTTP/H2 packet request"))?;
            let PreparedRequestSet::PacketUp {
                upload,
                max_payload_bytes,
                ..
            } = requests
            else {
                return Err(invalid("XHTTP/H2 packet-up transport expected"));
            };
            UploadTemplate::Packet {
                template: upload,
                max_payload: max_payload_bytes,
                interval: xhttp.stream_up().min_posts_interval_ms(),
                depth: xhttp
                    .packet_pipeline_depth()
                    .and_then(|depth| NonZeroUsize::new(depth.get() as usize))
                    .unwrap_or(DEFAULT_PIPELINE_DEPTH),
            }
        };
        Ok(Self {
            template,
            pool: ParentPool::prepare(xhttp, security)?,
            shared_download: match (stream.xhttp_download(), xhttp.mode()) {
                (None, XhttpMode::StreamUp) => Some(prepare_template(
                    xhttp,
                    security,
                    XhttpStreamRequestKind::StreamDown,
                )?),
                (None, XhttpMode::PacketUp) => Some(prepare_template(
                    xhttp,
                    security,
                    XhttpStreamRequestKind::PacketDown,
                )?),
                _ => None,
            },
        })
    }

    pub fn is_duplex(&self) -> bool {
        matches!(self.template, UploadTemplate::Duplex(_))
    }

    pub fn slot_kind(&self) -> SlotKind {
        match self.template {
            UploadTemplate::Packet { .. } => SlotKind::Packet,
            _ => SlotKind::Fixed,
        }
    }

    /// Opens an HTTP/2 stream-one duplex upload/download stream on `slot`.
    ///
    /// # Errors
    /// Returns a failure if the plan is not duplex, request preparation fails, header limits
    /// are exceeded, or request submission fails.
    pub async fn open_duplex(
        &self,
        mut slot: Reservation,
        deadline: std::time::Instant,
        cancel: &CancellationToken,
    ) -> Result<StreamingIo, VlessRawFailure> {
        let UploadTemplate::Duplex(template) = &self.template else {
            return Err(super::failure(
                crate::vless_raw_state::VlessRawFailureKind::Internal,
            ));
        };
        let request = materialize(template, "")?;
        if let Some(configured) = template.header_limits()
            && !weneed_xhttp::xhttp_packet_encode::request_fits_header_budget(
                &request,
                configured,
                slot.peer_header_limit(),
            )
        {
            return Err(super::failure(
                crate::vless_raw_state::VlessRawFailureKind::Io(io::ErrorKind::InvalidInput),
            ));
        }
        let (response, stream) = slot.submit(request, false, deadline, cancel).await?;
        let path = slot.parent().path.clone();
        let max_frame = slot.parent().max_send_data_frame;
        let stream = StreamingUpload {
            stream,
            closed: false,
            duplex: true,
            response: PostResponse::Done,
            path: path.clone(),
            max_frame,
        };
        Ok(StreamingIo {
            session: crate::vless_raw_io::XhttpSessionMetadata::new(XhttpClientMode::StreamOne, "", None),
            download: Box::new(ResponseReader::with_path(response, path.clone())),
            download_finished: false,
            response_close: FinalResponse::default(),
            upload: Upload::Stream {
                stream,
                _slot: slot,
            },
            path,
        })
    }

    /// Opens split HTTP/2 upload and download streams using the shared download template.
    ///
    /// # Errors
    /// Returns a failure if no shared download template is configured or opening either leg fails.
    pub async fn open_shared(
        &self,
        upload: Reservation,
        download: Reservation,
        packet_redial: Option<PacketRedial>,
        deadline: std::time::Instant,
        cancel: &CancellationToken,
    ) -> Result<StreamingIo, VlessRawFailure> {
        let template = self
            .shared_download
            .as_ref()
            .ok_or_else(|| super::failure(crate::vless_raw_state::VlessRawFailureKind::Internal))?;
        self.open(
            upload,
            packet_redial,
            deadline,
            cancel,
            async move |session| {
                open_download(template, download, session, deadline, cancel)
                    .await
                    .map(|reader| Box::new(reader) as XhttpDownloadStream)
            },
        )
        .await
    }

    /// Opens an HTTP/2 upload leg paired with a caller-provided download opener.
    ///
    /// # Errors
    /// Returns a failure if session generation, request preparation, header limits, or opening
    /// either leg fails.
    pub async fn open(
        &self,
        mut upload: Reservation,
        packet_redial: Option<PacketRedial>,
        deadline: std::time::Instant,
        cancel: &CancellationToken,
        open_download: impl AsyncFnOnce(&str) -> Result<XhttpDownloadStream, VlessRawFailure>,
    ) -> Result<StreamingIo, VlessRawFailure> {
        let mut random = SystemPacketRequestRandom::new();
        let session = match &self.template {
            UploadTemplate::Stream(template) => template.generate_session_id(&mut random),
            UploadTemplate::Packet { template, .. } => template.generate_session_id(&mut random),
            UploadTemplate::Duplex(_) => {
                return Err(super::failure(
                    crate::vless_raw_state::VlessRawFailureKind::Internal,
                ));
            }
        }
        .map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &io::Error::other(error)))?;
        let path = upload.parent().path.clone();
        let max_frame = upload.parent().max_send_data_frame;
        let (download, upload) = match &self.template {
            UploadTemplate::Stream(template) => {
                let request = materialize(template, &session)?;
                if let Some(configured) = template.header_limits()
                    && !weneed_xhttp::xhttp_packet_encode::request_fits_header_budget(
                        &request,
                        configured,
                        upload.peer_header_limit(),
                    )
                {
                    return Err(super::failure(
                        crate::vless_raw_state::VlessRawFailureKind::Io(io::ErrorKind::InvalidInput),
                    ));
                }
                let download = open_download(&session).await?;
                let (response, stream) = upload.submit(request, false, deadline, cancel).await?;
                let stream = StreamingUpload {
                    stream,
                    closed: false,
                    duplex: false,
                    response: PostResponse::Headers(response),
                    path: path.clone(),
                    max_frame,
                };
                (
                    download,
                    Upload::Stream {
                        stream,
                        _slot: upload,
                    },
                )
            }
            UploadTemplate::Packet {
                template,
                max_payload,
                interval,
                depth,
            } => {
                let redial = packet_redial.ok_or_else(|| {
                    super::failure(crate::vless_raw_state::VlessRawFailureKind::Internal)
                })?;
                let queued = packet::PacketUpload::new(
                    Arc::clone(template),
                    session.clone(),
                    *max_payload,
                    *interval,
                    *depth,
                    upload,
                    redial,
                ).map_err(|error| VlessRawFailure::io(VlessRawPhase::Connect, &error))?;
                let download = open_download(&session).await?;
                (download, Upload::Packet(Box::new(queued)))
            }
            UploadTemplate::Duplex(_) => {
                return Err(super::failure(
                    crate::vless_raw_state::VlessRawFailureKind::Internal,
                ));
            }
        };
        let (mode, flights) = match &upload {
            Upload::Packet(packet) => (XhttpClientMode::PacketUp, Some(Arc::clone(&packet.flights))),
            Upload::Stream { .. } => (XhttpClientMode::StreamUp, None),
        };
        Ok(StreamingIo {
            session: crate::vless_raw_io::XhttpSessionMetadata::new(mode, &session, flights),
            download,
            download_finished: false,
            response_close: FinalResponse::default(),
            upload,
            path,
        })
    }
}

pub struct StreamingIo {
    pub(crate) session: crate::vless_raw_io::XhttpSessionMetadata,
    download: XhttpDownloadStream,
    download_finished: bool,
    response_close: FinalResponse,
    upload: Upload,
    path: Option<PathLease>,
}

impl StreamingIo {
    /// A split POST can outlive both application terminals. Dropping its
    /// response early queues CANCEL and can discard the request `END_STREAM`.
    /// Only the last half owns the response waker and bounded deadline.
    fn poll_final_response(&mut self, cx: &mut Context<'_>, half: FinalHalf) -> Poll<io::Result<()>> {
        let Upload::Stream { stream, .. } = &mut self.upload else {
            return Poll::Ready(Ok(()));
        };
        stream.response.check()?;
        let done = self.download_finished;
        #[cfg(feature = "udp-relay")]
        let done = done || self.response_close.withdrawing();
        if !done || !stream.closed || stream.duplex {
            return Poll::Ready(Ok(()));
        }
        match self.response_close.poll(cx, half, |cx| stream.poll_response(cx)) {
            Poll::Ready(Err(error)) if stream.response.check().is_ok() => stream.response.fail(error),
            result => result,
        }
    }
    pub(crate) fn abort_upload(&mut self) {
        match &mut self.upload {
            Upload::Stream { stream, .. } => stream.stream.send_reset(h2::Reason::CANCEL),
            Upload::Packet(packet) => packet.flights.cancellation().cancel(),
        }
    }

    #[must_use]
    pub fn network_lease(&self) -> Option<&PathLease> {
        self.path.as_ref()
    }

    #[must_use]
    pub fn preferred_write_chunk(&self) -> Option<usize> {
        match &self.upload {
            Upload::Stream { stream, .. } => stream.max_frame,
            Upload::Packet(packet) => packet.preferred_write_chunk(),
        }
    }
}

enum Upload {
    Stream {
        stream: StreamingUpload,
        _slot: Reservation,
    },
    Packet(Box<packet::PacketUpload>),
}

impl Upload {
    fn writer(&mut self) -> &mut (dyn AsyncWrite + Unpin) {
        match self {
            Self::Stream { stream, .. } => stream,
            Self::Packet(packet) => packet.as_mut(),
        }
    }
}

impl AsyncRead for StreamingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        #[cfg(feature = "udp-relay")]
        if let Some(signal) = this.session.split_datagram() {
            if signal.is_cancelled() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            let result = this.poll_download(cx, output);
            this.response_close.observe_reader(cx, result.is_pending());
            return result;
        }
        this.poll_download(cx, output)
    }
}

impl StreamingIo {
    fn poll_download(&mut self, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.download_finished {
            return self.poll_final_response(cx, FinalHalf::Download);
        }
        if let Upload::Packet(packet) = &self.upload {
            packet.observe_read(cx)?;
        }
        if let Upload::Stream { stream, .. } = &mut self.upload
            && let Poll::Ready(result) = stream.poll_response(cx)
        {
            result?;
        }
        let available = output.remaining();
        let result = Pin::new(self.download.as_mut()).poll_read(cx, output);
        if matches!(result, Poll::Ready(Ok(()))) && output.remaining() == available {
            self.download_finished = true;
            return self.poll_final_response(cx, FinalHalf::Download);
        }
        if let Poll::Ready(Err(error)) = &result
            && let Upload::Stream { stream, .. } = &self.upload
            && let Some(error) = error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<h2::Error>())
            && stream.duplex
            && peer_finished_response(&stream.stream, error)
        {
            // Only this duplex stream can prove the response ended before
            // the remote NO_ERROR reset. Preserve that decision on re-poll.
            self.download_finished = true;
            return Poll::Ready(Ok(()));
        }
        result
    }
}

impl AsyncWrite for StreamingIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.upload.writer()).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.upload.writer()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        #[cfg(feature = "udp-relay")]
        this.response_close.take_upload(&this.session);
        ready!(Pin::new(this.upload.writer()).poll_shutdown(cx))?;
        let result = this.poll_final_response(cx, FinalHalf::Upload);
        #[cfg(feature = "udp-relay")]
        if !this.download_finished && this.response_close.release_get(cx, result.is_ready()) {
            this.download = Box::new(tokio::io::empty());
            this.download_finished = true;
        }
        result
    }
}

enum PostResponse {
    Headers(ResponseFuture),
    Body {
        stream: h2::RecvStream,
        remaining: usize,
    },
    Done,
    Failed(Arc<io::Error>),
}

struct StreamingUpload {
    stream: SendStream<Bytes>,
    closed: bool,
    duplex: bool,
    response: PostResponse,
    path: Option<PathLease>,
    max_frame: Option<usize>,
}

// A peer can stop receiving after ending its response. The reset and
// END_STREAM must belong to this exact stream, even on a shared H2 parent.
fn peer_finished_response(stream: &SendStream<Bytes>, error: &h2::Error) -> bool {
    let state = stream.send_state();
    error.is_remote()
        && error.is_reset()
        && error.reason() == Some(h2::Reason::NO_ERROR)
        && !state.peer_excluded_by_goaway
        && state.queued_data_bytes == 0
        && state.codec_pending_data_bytes == 0
        && state.discarded_data_bytes == 0
        && state.remote_reset.is_some_and(|reset| {
            reset.after_end_stream && reset.reason == h2::Reason::NO_ERROR
        })
}

impl StreamingUpload {
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.response
            .poll_with_upload(cx, Some(&self.stream), self.path.as_ref())
    }

    fn poll_completed_reset(
        &mut self,
        cx: &mut Context<'_>,
        error: h2::Error,
    ) -> Poll<io::Result<()>> {
        if !peer_finished_response(&self.stream, &error) {
            return Poll::Ready(Err(map_h2_io_error(self.path.as_ref(), error)));
        }
        // A split POST must also have a valid status and bounded response.
        // The duplex response is read separately by the download reader.
        self.poll_response(cx)
    }
}

impl PostResponse {
    fn body(response: http::Response<h2::RecvStream>) -> io::Result<Self> {
        if response.status() != StatusCode::OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                weneed_transport_core::PacketSendError::BadStatus(response.status().as_u16()),
            ));
        }
        Ok(Self::Body {
            stream: response.into_body(),
            remaining: RESPONSE_LIMIT,
        })
    }

    fn check(&self) -> io::Result<()> {
        if let Self::Failed(error) = self {
            return Err(io::Error::new(error.kind(), Arc::clone(error)));
        }
        Ok(())
    }

    fn fail(&mut self, error: io::Error) -> Poll<io::Result<()>> {
        *self = Self::Failed(Arc::new(error));
        Poll::Ready(self.check())
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_upload(cx, None, None)
    }

    fn poll_with_upload(
        &mut self,
        cx: &mut Context<'_>,
        upload: Option<&SendStream<Bytes>>,
        path: Option<&PathLease>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self {
                PostResponse::Headers(response) => match ready!(Pin::new(response).poll(cx)) {
                    Ok(response) => match Self::body(response) {
                        Ok(body) => *self = body,
                        Err(error) => return self.fail(error),
                    },
                    Err(error) => return self.fail(map_h2_io_error(path, error)),
                },
                PostResponse::Body { stream, remaining } => match ready!(stream.poll_data(cx)) {
                    Some(Ok(bytes)) => {
                        let Some(left) = remaining.checked_sub(bytes.len()) else {
                            return self.fail(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XHTTP/H2 upload response too large",
                            ));
                        };
                        *remaining = left;
                        if let Err(error) = stream.flow_control().release_capacity(bytes.len()) {
                            return self.fail(map_h2_io_error(path, error));
                        }
                    }
                    Some(Err(error)) => return self.finish_reset(upload, path, error),
                    None => match ready!(stream.poll_trailers(cx)) {
                        Ok(_) => *self = Self::Done,
                        Err(error) => return self.finish_reset(upload, path, error),
                    },
                },
                PostResponse::Done | PostResponse::Failed(_) => {
                    return Poll::Ready(self.check());
                }
            }
        }
    }

    fn finish_reset(
        &mut self,
        upload: Option<&SendStream<Bytes>>,
        path: Option<&PathLease>,
        error: h2::Error,
    ) -> Poll<io::Result<()>> {
        if upload.is_some_and(|send| peer_finished_response(send, &error)) {
            *self = Self::Done;
            Poll::Ready(Ok(()))
        } else {
            self.fail(map_h2_io_error(path, error))
        }
    }
}

impl AsyncWrite for StreamingUpload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.response.check()?;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        poll_h2_send(
            &mut this.stream,
            cx,
            UploadData::Stream(data),
            this.path.as_ref(),
            this.max_frame,
        )
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.response.check()?;
        let drained = ready!(self.stream.poll_send_drain(cx));
        if let Some(error) = self.stream.send_error() {
            if drained.queued_data_bytes != 0
                || drained.codec_pending_data_bytes != 0
                || drained.discarded_data_bytes != 0
            {
                return Poll::Ready(Err(map_h2_io_error(self.path.as_ref(), error)));
            }
            return self.poll_completed_reset(cx, error);
        }
        if drained.discarded_data_bytes != 0 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            ready!(self.as_mut().poll_flush(cx))?;
            let end = match self.stream.send_error() {
                Some(error) => Err(error),
                None => self.stream.send_data(Bytes::new(), true),
            };
            if let Err(error) = end {
                ready!(self.poll_completed_reset(cx, error))?;
            }
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

// A stream borrows a caller buffer for this poll only. A finite packet
// already owns its retryable body and can lend a shared view to H2.
#[derive(Clone, Copy)]
enum UploadData<'a> {
    Stream(&'a [u8]),
    Packet(&'a Bytes),
}

fn poll_h2_send(
    stream: &mut SendStream<Bytes>,
    cx: &mut Context<'_>,
    data: UploadData<'_>,
    path: Option<&PathLease>,
    max_frame: Option<usize>,
) -> Poll<io::Result<usize>> {
    if let Some(error) = stream.send_error() {
        return Poll::Ready(Err(map_h2_io_error(path, error)));
    }
    let chunk_limit = max_frame.map_or(UPLOAD_CHUNK, |limit| limit.min(UPLOAD_CHUNK));
    let available = match data {
        UploadData::Stream(bytes) => bytes.len(),
        UploadData::Packet(bytes) => bytes.len(),
    };
    let requested = available.min(chunk_limit);
    if requested == 0 {
        return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
    }
    stream.reserve_capacity(requested);
    let mut capacity = stream.capacity();
    if capacity == 0 {
        capacity = match ready!(stream.poll_capacity(cx)) {
            Some(Ok(capacity)) => capacity,
            Some(Err(error)) => return Poll::Ready(Err(map_h2_io_error(path, error))),
            None => return Poll::Ready(Err(map_h2_send_closed(path))),
        };
        if capacity == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
    }
    let written = requested.min(capacity);
    // Both slices are bounded by the source length and granted capacity.
    let (chunk, end_of_stream) = match data {
        UploadData::Stream(buf) => (Bytes::copy_from_slice(&buf[..written]), false),
        UploadData::Packet(buf) => (buf.slice(..written), written == available),
    };
    stream
        .send_data(chunk, end_of_stream)
        .map_err(|error| map_h2_io_error(path, error))?;
    Poll::Ready(Ok(written))
}
