// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One RPC owns its framing, accepted write and deadlines. Only the h2
//! connection driver owns the physical IO. Dropping a stream resets that stream.
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use weneed_stream_transport::grpc_wire::{
    DecodeStep, GrpcMode, MessageDecoder, ResponseCompletion, ResponseError, ResponseState,
    StatusPolicy, WireError, WireLimits, encode_chunk, encode_message,
};

const WRITE_CHUNK: usize = 16 * 1024;
const POLL_STEPS: usize = 64;

const fn protobuf_varint_len(mut value: usize) -> usize {
    let mut len = 1_usize;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Computes the largest gRPC application payload whose encoded envelope
/// (5-byte gRPC header + protobuf tag/length varint(s)) fits inside `h2_max_frame`.
#[must_use]
pub fn max_grpc_payload_for_h2_frame(mode: GrpcMode, h2_max_frame: usize) -> Option<usize> {
    const GRPC_HEADER_BYTES: usize = 5;
    if h2_max_frame <= GRPC_HEADER_BYTES + 2 {
        return None;
    }
    let mut best = 0_usize;
    // Search downwards from `h2_max_frame` over the tiny overhead window (<= 24 bytes).
    let start = h2_max_frame.saturating_sub(GRPC_HEADER_BYTES);
    let end = start.saturating_sub(24);
    let mut candidate = start;
    while candidate > end {
        let encoded_len = match mode {
            GrpcMode::Tun => GRPC_HEADER_BYTES + 1 + protobuf_varint_len(candidate) + candidate,
            GrpcMode::TunMulti => {
                if candidate > 1 {
                    let left = candidate.div_ceil(2);
                    let right = candidate - left;
                    GRPC_HEADER_BYTES
                        + 1
                        + protobuf_varint_len(left)
                        + left
                        + 1
                        + protobuf_varint_len(right)
                        + right
                } else {
                    GRPC_HEADER_BYTES + 1 + protobuf_varint_len(candidate) + candidate
                }
            }
        };
        if encoded_len <= h2_max_frame {
            best = candidate;
            break;
        }
        candidate = candidate.saturating_sub(1);
    }
    (best > 0).then_some(best)
}
#[cfg(test)]
mod tests;

#[derive(Debug)]
pub enum GrpcIoError {
    H2(h2::Error),
    Wire(WireError),
    Response(ResponseError),
    RpcDeadline,
    EstablishmentDeadline,
    Cancelled,
    PathLeaseInvalidated,
    LocalReadDeadline,
    LocalWriteDeadline,
    SendClosed,
    PendingUpload,
}
impl fmt::Display for GrpcIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::H2(e) => write!(f, "gRPC H2: {e}"),
            Self::Wire(e) => write!(f, "gRPC message: {e}"),
            Self::Response(e) => write!(f, "gRPC response: {e}"),
            Self::RpcDeadline => f.write_str("gRPC total RPC deadline expired"),
            Self::EstablishmentDeadline => {
                f.write_str("gRPC absolute establishment deadline expired")
            }
            Self::Cancelled => f.write_str("gRPC RPC cancelled"),
            Self::PathLeaseInvalidated => {
                f.write_str("gRPC parent network path lease invalidated")
            }
            Self::LocalReadDeadline => f.write_str("gRPC local read deadline expired"),
            Self::LocalWriteDeadline => f.write_str("gRPC local write deadline expired"),
            Self::SendClosed => {
                f.write_str("gRPC H2 send side closed without an available reset reason")
            }
            Self::PendingUpload => {
                f.write_str("gRPC peer stopped the request with accepted upload DATA still pending or discarded")
            }
        }
    }
}
impl Error for GrpcIoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        static PATH_LEASE_INVALIDATED: crate::vless_raw_state::NetworkPathLeaseInvalidated =
            crate::vless_raw_state::NetworkPathLeaseInvalidated;
        match self {
            Self::H2(e) => Some(e),
            Self::Wire(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::PathLeaseInvalidated => Some(&PATH_LEASE_INVALIDATED),
            Self::RpcDeadline
            | Self::EstablishmentDeadline
            | Self::Cancelled
            | Self::LocalReadDeadline
            | Self::LocalWriteDeadline
            | Self::SendClosed
            | Self::PendingUpload => None,
        }
    }
}
impl GrpcIoError {
    pub fn category(&self) -> crate::GrpcFailureKind {
        use crate::GrpcFailureKind as K;
        match self {
            Self::H2(error) if error.is_go_away() => K::GoAway(error.reason().map_or(0, u32::from)),
            Self::H2(error) if error.is_reset() => K::Reset(error.reason().map_or(0, u32::from)),
            Self::H2(error) if error.is_user() => K::LocalH2,
            Self::H2(_) => K::Connection,
            Self::Wire(_) => K::Message,
            Self::Response(ResponseError::HttpStatus(code)) => K::HttpStatus(*code),
            Self::Response(ResponseError::GrpcStatus { code, .. }) => K::GrpcStatus(*code),
            Self::Response(ResponseError::MissingGrpcStatus) => K::MissingStatus,
            Self::Response(ResponseError::UnsupportedEncoding) => K::UnsupportedCompression,
            Self::Response(_) => K::InvalidResponse,
            Self::RpcDeadline => K::RpcDeadline,
            Self::EstablishmentDeadline => K::EstablishmentDeadline,
            Self::Cancelled | Self::PathLeaseInvalidated => K::Cancelled,
            Self::LocalReadDeadline => K::LocalReadDeadline,
            Self::LocalWriteDeadline => K::LocalWriteDeadline,
            Self::SendClosed => K::StreamClosed,
            Self::PendingUpload => K::PendingUpload,
        }
    }
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::RpcDeadline
            | Self::EstablishmentDeadline
            | Self::LocalReadDeadline
            | Self::LocalWriteDeadline => io::ErrorKind::TimedOut,
            Self::Cancelled | Self::PathLeaseInvalidated => io::ErrorKind::ConnectionAborted,
            Self::H2(error) if error.is_user() => io::ErrorKind::InvalidInput,
            Self::H2(error) => error
                .get_io()
                .map_or(io::ErrorKind::ConnectionReset, io::Error::kind),
            Self::SendClosed | Self::PendingUpload => io::ErrorKind::BrokenPipe,
            Self::Wire(_) | Self::Response(_) => io::ErrorKind::InvalidData,
        }
    }
}

#[derive(Default)]
struct DeadlineState {
    read: Option<Instant>,
    write: Option<Instant>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    establish_on_headers: bool,
    cancelled: bool,
    stop_read_admission: bool,
}

/// Local read/write deadlines never mutate the shared TCP/TLS connection.
#[derive(Clone, Default)]
pub struct GrpcDeadlineHandle(Arc<Mutex<DeadlineState>>);
impl GrpcDeadlineHandle {
    /// The inner protocol has no separate response handshake. The RPC still
    /// needs valid initial headers and keeps its independent total deadline.
    pub(crate) fn through_response_headers() -> Self {
        Self(Arc::new(Mutex::new(DeadlineState {
            establish_on_headers: true,
            ..DeadlineState::default()
        })))
    }

    /// Checks cancellation and the local read or write deadline while registering the task waker.
    ///
    /// # Errors
    /// Returns an error if the handle has been cancelled or the local deadline has expired.
    pub fn poll_local_deadline(
        &self,
        cx: &mut Context<'_>,
        read: bool,
        timer: &mut GrpcLocalTimer,
    ) -> io::Result<()> {
        let (deadline, cancelled) = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let target = if read {
                &mut state.read_waker
            } else {
                &mut state.write_waker
            };
            if !target
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                *target = Some(cx.waker().clone());
            }
            (if read { state.read } else { state.write }, state.cancelled)
        };
        if cancelled {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                GrpcIoError::Cancelled,
            ));
        }
        if timer.expired(deadline, cx) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if read {
                    GrpcIoError::LocalReadDeadline
                } else {
                    GrpcIoError::LocalWriteDeadline
                },
            ));
        }
        Ok(())
    }
    pub fn wake_waiters(&self) {
        wake_deadlines(&self.0);
    }
    #[must_use]
    pub fn io_waker(&self) -> Waker {
        Waker::from(Arc::new(GrpcIoWake(Arc::downgrade(&self.0))))
    }
    pub fn detach(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cancelled = true;
        state.read_waker = None;
        state.write_waker = None;
    }
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.read = deadline;
        let waker = state.read_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.write = deadline;
        let waker = state.write_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
    pub fn cancel(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cancelled = true;
        let read = state.read_waker.take();
        let write = state.write_waker.take();
        drop(state);
        if let Some(waker) = read {
            waker.wake();
        }
        if let Some(waker) = write {
            waker.wake();
        }
    }
    /// Stop admission of new HTTP/2 DATA into the server RPC reader. Existing
    /// message/record owners still drain, with truncation reported honestly.
    pub fn stop_read_admission(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.stop_read_admission = true;
        let waker = state.read_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
fn wake_deadlines(shared: &Arc<Mutex<DeadlineState>>) {
    let (read, write) = {
        let mut state = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.read_waker.take(), state.write_waker.take())
    };
    if let Some(waker) = read {
        waker.wake();
    }
    if let Some(waker) = write {
        waker.wake();
    }
}
struct GrpcIoWake(Weak<Mutex<DeadlineState>>);
impl Wake for GrpcIoWake {
    fn wake(self: Arc<Self>) {
        if let Some(shared) = self.0.upgrade() {
            wake_deadlines(&shared);
        }
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(shared) = self.0.upgrade() {
            wake_deadlines(&shared);
        }
    }
}

#[derive(Default)]
pub struct GrpcLocalTimer {
    at: Option<Instant>,
    sleep: Option<Pin<Box<Sleep>>>,
}
impl GrpcLocalTimer {
    pub fn expired(&mut self, at: Option<Instant>, cx: &mut Context<'_>) -> bool {
        let Some(at) = at else {
            self.at = None;
            self.sleep = None;
            return false;
        };
        if at <= Instant::now() {
            self.at = Some(at);
            self.sleep = None;
            return true;
        }
        if self.at != Some(at) || self.sleep.is_none() {
            self.at = Some(at);
            self.sleep = Some(Box::pin(tokio::time::sleep_until(at.into())));
        }
        self.sleep
            .as_mut()
            .is_some_and(|sleep| sleep.as_mut().poll(cx).is_ready())
    }
}
type WaitTimer = GrpcLocalTimer;

/// This lease has no physical-close action. A stream's last owner returns its
/// local admission permit and notifies the parent's idle policy.
pub trait StreamLease: Send + Sync {
    fn observe_buffer(&self, _bytes: usize) {}
    fn network_lease(&self) -> Option<&crate::PathLease> {
        None
    }
}

struct StreamDecoder(Option<MessageDecoder>);

impl StreamDecoder {
    fn decode(&mut self, input: &mut Bytes) -> Result<DecodeStep, WireError> {
        match &mut self.0 {
            Some(decoder) => decoder.decode(input),
            None => Err(WireError::InvalidLimits),
        }
    }

    fn finish(&mut self) -> Result<(), WireError> {
        match &mut self.0 {
            Some(decoder) => decoder.finish(),
            None => Err(WireError::InvalidLimits),
        }
    }

    fn at_message_boundary(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(MessageDecoder::at_message_boundary)
    }

    fn buffered_data_bytes(&self) -> usize {
        self.0
            .as_ref()
            .map_or(0, MessageDecoder::buffered_data_bytes)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum GrpcStreamRole {
    Client,
    Server,
}

impl GrpcStreamRole {
    const fn is_server(self) -> bool {
        matches!(self, Self::Server)
    }
}

pub struct GrpcStream {
    send: h2::SendStream<Bytes>,
    response: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    status: Option<ResponseState>,
    completion: Option<ResponseCompletion>,
    decoder: StreamDecoder,
    limits: WireLimits,
    mode: GrpcMode,
    write_chunk: usize,
    aligned_chunk: Option<usize>,
    input: Bytes,
    ready: VecDeque<Bytes>,
    output: Bytes,
    read_done: bool,
    read_stopped: bool,
    write_done: bool,
    request_end: Option<crate::GrpcRequestEnd>,
    role: GrpcStreamRole,
    server_status: u16,
    error: Option<Arc<GrpcIoError>>,
    deadlines: GrpcDeadlineHandle,
    scheduler: Waker,
    read_timer: WaitTimer,
    write_timer: WaitTimer,
    total_read_timer: WaitTimer,
    total_write_timer: WaitTimer,
    rpc_deadline: Option<Instant>,
    establishment_deadline: Option<Instant>,
    establishment_timer: GrpcLocalTimer,
    lease: Option<Box<dyn StreamLease>>,
    parent_facts: Option<(usize, Arc<crate::vless_raw_state::RawSessionFacts>)>,
    session_facts: Option<Arc<crate::vless_raw_state::RawSessionFacts>>,
}

impl GrpcStream {
    pub fn network_lease(&self) -> Option<&crate::PathLease> {
        self.lease.as_ref().and_then(|lease| lease.network_lease())
    }

    fn observe_path_lease_cancellation(&self) -> bool {
        let Some(lease) = self.network_lease() else {
            return false;
        };
        if !lease.is_revoked() {
            return false;
        }
        lease.observe_cancellation(crate::NetworkOwnerKind::GrpcStream);
        true
    }

    fn map_h2_error(&self, error: h2::Error) -> GrpcIoError {
        if error.is_io() && self.observe_path_lease_cancellation() {
            GrpcIoError::PathLeaseInvalidated
        } else {
            GrpcIoError::H2(error)
        }
    }

    fn map_send_closed(&self) -> GrpcIoError {
        if self.observe_path_lease_cancellation() {
            GrpcIoError::PathLeaseInvalidated
        } else {
            GrpcIoError::SendClosed
        }
    }

    fn observe_buffers(&self) {
        if let Some(facts) = &self.session_facts {
            let snapshot = self.send_snapshot();
            facts.update(|state| state.grpc_send = Some(snapshot));
        }
        if let Some(lease) = &self.lease {
            lease.observe_buffer(
                self.input.len()
                    + self.output.len()
                    + self.decoder.buffered_data_bytes()
                    + self.ready.iter().map(Bytes::len).sum::<usize>(),
            );
        }
    }
    #[must_use]
    pub fn client(
        response: h2::client::ResponseFuture,
        send: h2::SendStream<Bytes>,
        mode: GrpcMode,
        policy: StatusPolicy,
        rpc_deadline: Option<Instant>,
        lease: Box<dyn StreamLease>,
    ) -> Self {
        let mut stream = Self::base(send, mode, rpc_deadline);
        stream.response = Some(response);
        stream.status = Some(ResponseState::new(mode, policy));
        stream.lease = Some(lease);
        stream
    }

    #[must_use]
    pub fn server(
        recv: h2::RecvStream,
        send: h2::SendStream<Bytes>,
        mode: GrpcMode,
        rpc_deadline: Option<Instant>,
    ) -> Self {
        let mut stream = Self::base(send, mode, rpc_deadline);
        stream.recv = Some(recv);
        stream.role = GrpcStreamRole::Server;
        stream
    }

    fn base(send: h2::SendStream<Bytes>, mode: GrpcMode, rpc_deadline: Option<Instant>) -> Self {
        let limits = WireLimits::default();
        let deadlines = GrpcDeadlineHandle::default();
        let scheduler = deadlines.io_waker();
        let (decoder, error) = match MessageDecoder::new(mode, limits) {
            Ok(decoder) => (StreamDecoder(Some(decoder)), None),
            Err(err) => (StreamDecoder(None), Some(Arc::new(GrpcIoError::Wire(err)))),
        };
        Self {
            send,
            response: None,
            recv: None,
            status: None,
            completion: None,
            decoder,
            limits,
            mode,
            write_chunk: WRITE_CHUNK,
            aligned_chunk: None,
            input: Bytes::new(),
            ready: VecDeque::new(),
            output: Bytes::new(),
            read_done: false,
            read_stopped: false,
            write_done: false,
            request_end: None,
            role: GrpcStreamRole::Client,
            server_status: 0,
            error,
            deadlines,
            scheduler,
            read_timer: WaitTimer::default(),
            write_timer: WaitTimer::default(),
            total_read_timer: WaitTimer::default(),
            total_write_timer: WaitTimer::default(),
            rpc_deadline,
            establishment_deadline: None,
            establishment_timer: GrpcLocalTimer::default(),
            lease: None,
            parent_facts: None,
            session_facts: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn rpc_deadline_for_test(&self) -> Option<Instant> {
        self.rpc_deadline
    }

    #[must_use]
    pub fn with_max_h2_frame_size(mut self, max_h2_frame: Option<usize>) -> Self {
        if let Some(payload) =
            max_h2_frame.and_then(|limit| max_grpc_payload_for_h2_frame(self.mode, limit))
        {
            let capped = payload.min(WRITE_CHUNK);
            self.write_chunk = capped;
            self.aligned_chunk = Some(capped);
        }
        self
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.aligned_chunk
    }

    pub fn deadline_handle(&self) -> GrpcDeadlineHandle {
        self.deadlines.clone()
    }
    #[must_use]
    pub fn with_deadline_handle(mut self, handle: GrpcDeadlineHandle) -> Self {
        self.scheduler = handle.io_waker();
        self.deadlines = handle;
        self
    }
    #[must_use]
    pub fn with_establishment_deadline(mut self, deadline: Instant) -> Self {
        self.establishment_deadline = Some(deadline);
        self
    }
    #[must_use]
    pub fn with_parent_facts(
        mut self,
        generation: usize,
        facts: Arc<crate::vless_raw_state::RawSessionFacts>,
    ) -> Self {
        self.parent_facts = Some((generation, facts));
        self
    }
    pub fn observe_session(&mut self, facts: Arc<crate::vless_raw_state::RawSessionFacts>) {
        if let Some((generation, parent)) = &self.parent_facts {
            let parent = parent.snapshot();
            facts.update(|state| {
                state.grpc_parent_generation = Some(*generation);
                state.tcp_connected_at = parent.tcp_connected_at;
                state.tcp_or_tls_ready_at = parent.tcp_or_tls_ready_at;
                state.authenticated_at = parent.authenticated_at;
                state.tls_handshake_started_at = parent.tls_handshake_started_at;
                state.tls_handshake_completed_at = parent.tls_handshake_completed_at;
                state.negotiated_tls_version = parent.negotiated_tls_version;
                state
                    .negotiated_alpn_escaped
                    .clone_from(&parent.negotiated_alpn_escaped);
            });
        }
        self.session_facts = Some(facts);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub const fn completion(&self) -> Option<ResponseCompletion> {
        self.completion
    }
    pub const fn request_end(&self) -> Option<crate::GrpcRequestEnd> {
        self.request_end
    }

    fn send_snapshot(&self) -> crate::GrpcSendSnapshot {
        let h2 = self.send.send_state();
        crate::GrpcSendSnapshot {
            stream_id: self.send.stream_id().as_u32(),
            grpc_output_bytes: self.output.len(),
            h2_queued_data_bytes: h2.queued_data_bytes,
            h2_codec_pending_data_bytes: h2.codec_pending_data_bytes,
            h2_discarded_data_bytes: h2.discarded_data_bytes,
            remote_reset: h2.remote_reset.map(|reset| crate::GrpcRemoteReset {
                code: reset.reason.into(),
                response_end_stream_received: reset.after_end_stream,
            }),
        }
    }

    fn record_request_end(&mut self, end: crate::GrpcRequestEnd) {
        self.request_end = Some(end);
        if let Some(facts) = &self.session_facts {
            facts.update(|state| state.grpc_request_end = Some(end));
        }
        self.observe_buffers();
    }

    fn has_remote_noerror_source(&self) -> bool {
        self.send.send_error().is_some_and(|error| {
            error.is_remote() && error.is_reset() && error.reason() == Some(h2::Reason::NO_ERROR)
        })
    }

    fn poll_submitted_request_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_wait(cx, false)?;
        let state = match self.send.poll_send_drain(cx) {
            Poll::Pending => {
                self.observe_buffers();
                return Poll::Pending;
            }
            Poll::Ready(state) => state,
        };
        let normal_remote_stop = state
            .remote_reset
            .is_some_and(|reset| reset.reason == h2::Reason::NO_ERROR && reset.after_end_stream)
            && self.has_remote_noerror_source();
        if let Some(error) = self.send.send_error()
            && !normal_remote_stop
        {
            let error = self.map_h2_error(error);
            return Poll::Ready(Err(self.remember(error)));
        }
        if state.queued_data_bytes != 0
            || state.codec_pending_data_bytes != 0
            || state.discarded_data_bytes != 0
        {
            return Poll::Ready(Err(self.remember(GrpcIoError::PendingUpload)));
        }
        self.write_done = true;
        self.observe_buffers();
        Poll::Ready(Ok(()))
    }
    pub fn poll_reset(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<h2::Reason, h2::Error>> {
        self.send.poll_reset(cx)
    }
    pub const fn response_finished(&self) -> bool {
        self.write_done
    }
    pub const fn request_end_received(&self) -> bool {
        self.role.is_server() && self.read_done
    }
    pub const fn read_admission_stopped(&self) -> bool {
        self.read_stopped
    }

    fn remember(&mut self, error: GrpcIoError) -> io::Error {
        if let Some(status) = self.status.as_mut() {
            let failure = match &error {
                GrpcIoError::H2(error) if error.is_reset() => error.reason().map_or(
                    ResponseError::Transport(
                        error
                            .get_io()
                            .map_or(io::ErrorKind::ConnectionReset, io::Error::kind),
                    ),
                    |reason| ResponseError::H2Reset(reason.into()),
                ),
                GrpcIoError::H2(_) => ResponseError::Transport(error.kind()),
                GrpcIoError::Wire(error) => ResponseError::Wire(error.clone()),
                GrpcIoError::Response(error) => error.clone(),
                GrpcIoError::RpcDeadline => ResponseError::RpcDeadline,
                GrpcIoError::Cancelled | GrpcIoError::PathLeaseInvalidated => {
                    ResponseError::Cancelled
                }
                GrpcIoError::SendClosed | GrpcIoError::PendingUpload => {
                    ResponseError::Transport(io::ErrorKind::BrokenPipe)
                }
                GrpcIoError::EstablishmentDeadline
                | GrpcIoError::LocalReadDeadline
                | GrpcIoError::LocalWriteDeadline => {
                    ResponseError::Transport(io::ErrorKind::TimedOut)
                }
            };
            status.record_failure(failure);
        }
        self.observe_buffers();
        let error = self.error.get_or_insert_with(|| Arc::new(error));
        io::Error::new(error.kind(), Arc::clone(error))
    }

    fn check_wait(&mut self, cx: &mut Context<'_>, read: bool) -> io::Result<()> {
        if let Some(error) = &self.error {
            return Err(io::Error::new(error.kind(), Arc::clone(error)));
        }
        let (local, cancelled, establish_on_headers) = {
            let mut state = self
                .deadlines
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if read {
                state.read_waker = Some(cx.waker().clone());
            } else {
                state.write_waker = Some(cx.waker().clone());
            }
            (
                if read { state.read } else { state.write },
                state.cancelled,
                state.establish_on_headers,
            )
        };
        if self.establishment_deadline.is_some()
            && self.response.is_none()
            && (establish_on_headers
                || self
                    .session_facts
                    .as_ref()
                    .is_none_or(|facts| facts.response_validated()))
        {
            self.establishment_deadline = None;
        }
        let total_expired = if read {
            self.total_read_timer.expired(self.rpc_deadline, cx)
        } else {
            self.total_write_timer.expired(self.rpc_deadline, cx)
        };
        let scheduler = self.scheduler.clone();
        let mut io_context = Context::from_waker(&scheduler);
        let establishment_expired = self
            .establishment_timer
            .expired(self.establishment_deadline, &mut io_context);
        if cancelled || total_expired || establishment_expired {
            self.send.send_reset(h2::Reason::CANCEL);
            return Err(self.remember(if cancelled {
                GrpcIoError::Cancelled
            } else if establishment_expired
                && self.rpc_deadline.is_none_or(|rpc| {
                    self.establishment_deadline
                        .is_some_and(|establishment| establishment < rpc)
                })
            {
                GrpcIoError::EstablishmentDeadline
            } else {
                GrpcIoError::RpcDeadline
            }));
        }
        if self.observe_path_lease_cancellation() {
            self.send.send_reset(h2::Reason::CANCEL);
            return Err(self.remember(GrpcIoError::PathLeaseInvalidated));
        }
        let timer = if read {
            &mut self.read_timer
        } else {
            &mut self.write_timer
        };
        if timer.expired(local, cx) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if read {
                    GrpcIoError::LocalReadDeadline
                } else {
                    GrpcIoError::LocalWriteDeadline
                },
            ));
        }
        Ok(())
    }

    fn poll_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_wait(cx, false)?;
        // Observe available response HEADERS from either direction, but a peer
        // may legitimately wait for request DATA before producing them.
        if let Poll::Ready(Err(error)) = self.poll_response_headers() {
            return Poll::Ready(Err(error));
        }
        if !self.output.is_empty()
            && self
                .send
                .send_state()
                .remote_reset
                .is_some_and(|reset| reset.reason == h2::Reason::NO_ERROR)
        {
            return Poll::Ready(Err(self.remember(GrpcIoError::PendingUpload)));
        }
        for _ in 0..POLL_STEPS {
            if self.output.is_empty() {
                return Poll::Ready(Ok(()));
            }
            self.send.reserve_capacity(self.output.len());
            let capacity = if self.send.capacity() == 0 {
                match self.send.poll_capacity(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(n))) => n,
                    Poll::Ready(Some(Err(error))) => {
                        let error = self.map_h2_error(error);
                        return Poll::Ready(Err(self.remember(error)));
                    }
                    Poll::Ready(None) => {
                        let error = self.send.send_error().map_or_else(
                            || self.map_send_closed(),
                            |error| self.map_h2_error(error),
                        );
                        return Poll::Ready(Err(self.remember(error)));
                    }
                }
            } else {
                self.send.capacity()
            };
            if capacity == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if capacity < self.output.len() {
                let send_state = self.send.send_state();
                if send_state.remote_reset.is_none()
                    && send_state.discarded_data_bytes == 0
                    && (send_state.queued_data_bytes != 0
                        || send_state.codec_pending_data_bytes != 0)
                {
                    match self.send.poll_send_drain(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(drained) => {
                            if drained.remote_reset.is_none()
                                && drained.discarded_data_bytes == 0
                                && drained.queued_data_bytes == 0
                                && drained.codec_pending_data_bytes == 0
                            {
                                continue;
                            }
                        }
                    }
                }
            }
            let count = capacity.min(self.output.len());
            let bytes = self.output.slice(..count);
            if let Err(error) = self.send.send_data(bytes, false) {
                // Preserve the accepted prefix locally when H2 rejected it.
                let error = self.send.send_error().unwrap_or(error);
                let error = self.map_h2_error(error);
                return Poll::Ready(Err(self.remember(error)));
            }
            self.output.advance(count);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn copy_ready(&mut self, output: &mut ReadBuf<'_>) -> bool {
        while let Some(front) = self.ready.front_mut() {
            let n = front.len().min(output.remaining());
            if let Some(prefix) = front.get(..n) {
                output.put_slice(prefix);
            }
            front.advance(n);
            if front.is_empty() {
                self.ready.pop_front();
            }
            if n != 0 {
                return true;
            }
        }
        false
    }

    fn poll_response_headers(&mut self) -> Poll<io::Result<()>> {
        let Some(response) = self.response.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let scheduler = self.scheduler.clone();
        let mut io_context = Context::from_waker(&scheduler);
        let response = match Pin::new(response).poll(&mut io_context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.deadlines.wake_waiters();
                let error = self.map_h2_error(error);
                return Poll::Ready(Err(self.remember(error)));
            }
            Poll::Ready(Ok(response)) => response,
        };
        self.response = None;
        self.deadlines.wake_waiters();
        let Some(status) = self.status.as_mut() else {
            return Poll::Ready(Err(self.remember(GrpcIoError::SendClosed)));
        };
        if let Err(error) = status.on_headers(
            response.status(),
            response.headers(),
            response.body().is_end_stream(),
        ) {
            return Poll::Ready(Err(self.remember(GrpcIoError::Response(error))));
        }
        self.recv = Some(response.into_body());
        Poll::Ready(Ok(()))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "One receive poll keeps owned-data drainage, H2 credit release and terminal-error precedence in a single control flow"
    )]
    fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.copy_ready(output) {
            return Poll::Ready(Ok(()));
        }
        if self.read_done || self.read_stopped {
            return Poll::Ready(Ok(()));
        }
        if self.response.is_some() {
            self.check_wait(cx, true)?;
            std::task::ready!(self.poll_response_headers())?;
        }
        for _ in 0..POLL_STEPS {
            let before = self.input.len();
            let decoded = self.decoder.decode(&mut self.input);
            let consumed = before.saturating_sub(self.input.len());
            if consumed != 0 && self.error.is_none() {
                // Capacity moves into the single bounded decoder/message owner.
                // Stop receiving the next message while ready data is pending.
                if let Some(recv) = self.recv.as_mut() {
                    if let Err(error) = recv.flow_control().release_capacity(consumed) {
                        // The decoded message already belongs to this RPC. Save
                        // the capacity error without hiding that valid data.
                        let error = self.map_h2_error(error);
                        self.remember(error);
                    }
                } else {
                    self.remember(GrpcIoError::SendClosed);
                }
            }
            match decoded {
                Err(error) => return Poll::Ready(Err(self.remember(GrpcIoError::Wire(error)))),
                Ok(DecodeStep::Message(message)) => {
                    self.ready
                        .extend(message.data.into_iter().filter(|data| !data.is_empty()));
                    if self.copy_ready(output) {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Ok(DecodeStep::Yield) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Ok(DecodeStep::NeedInput) => {}
            }
            // Drain only already-owned framing before the sticky terminal.
            // No new DATA is fetched after a reset/deadline/earlier IO error.
            self.check_wait(cx, true)?;
            let stop_new_input = self.role.is_server()
                && self
                    .deadlines
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stop_read_admission;
            if stop_new_input {
                if let Err(error) = self.decoder.finish() {
                    return Poll::Ready(Err(self.remember(GrpcIoError::Wire(error))));
                }
                self.read_stopped = true;
                return Poll::Ready(Ok(()));
            }
            let Some(recv) = self.recv.as_mut() else {
                return Poll::Ready(Err(self.remember(GrpcIoError::SendClosed)));
            };
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(data))) => {
                    self.input = data;
                }
                Poll::Ready(Some(Err(error))) => {
                    let error = self.map_h2_error(error);
                    return Poll::Ready(Err(self.remember(error)));
                }
                Poll::Ready(None) => {
                    if let Err(error) = self.decoder.finish() {
                        return Poll::Ready(Err(self.remember(GrpcIoError::Wire(error))));
                    }
                    let trailers = match recv.poll_trailers(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => {
                            let error = self.map_h2_error(error);
                            return Poll::Ready(Err(self.remember(error)));
                        }
                        Poll::Ready(Ok(trailers)) => trailers,
                    };
                    if let Some(status) = self.status.as_mut() {
                        if let Some(trailers) = trailers
                            && let Err(error) = status.on_trailers(&trailers)
                        {
                            return Poll::Ready(Err(self.remember(GrpcIoError::Response(error))));
                        }
                        match status.finish_normal(self.decoder.at_message_boundary()) {
                            Ok(completion) => {
                                self.completion = Some(completion);
                                if let Some(facts) = &self.session_facts {
                                    facts.update(|state| {
                                        state.grpc_response_completion = Some(match completion {
                                            ResponseCompletion::GrpcOk => {
                                                crate::GrpcResponseCompletion::GrpcStatusOk
                                            }
                                            ResponseCompletion::LegacyMissingStatus => {
                                                crate::GrpcResponseCompletion::LegacyMissingStatus
                                            }
                                        });
                                    });
                                }
                            }
                            Err(error) => {
                                return Poll::Ready(Err(
                                    self.remember(GrpcIoError::Response(error))
                                ));
                            }
                        }
                    }
                    if !self.role.is_server() {
                        let sent = self.send.send_state();
                        if let Some(reset) = sent.remote_reset {
                            if reset.reason != h2::Reason::NO_ERROR
                                || !reset.after_end_stream
                                || !self.has_remote_noerror_source()
                            {
                                let error = self
                                    .send
                                    .send_error()
                                    .map_or(GrpcIoError::SendClosed, GrpcIoError::H2);
                                return Poll::Ready(Err(self.remember(error)));
                            }
                            if self.request_end.is_some()
                                && (sent.queued_data_bytes != 0
                                    || sent.codec_pending_data_bytes != 0
                                    || sent.discarded_data_bytes != 0)
                            {
                                return Poll::Ready(Err(self.remember(GrpcIoError::PendingUpload)));
                            }
                        }
                    }
                    self.read_done = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl weneed_platform_net::RecordPlaintextBudget for GrpcStream {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_input(cx, output);
        this.observe_buffers();
        result
    }
}
impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_done || this.request_end.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        std::task::ready!(this.poll_output(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = this.write_chunk.min(input.len());
        let Some(chunk) = input.get(..count) else {
            return Poll::Ready(Ok(0));
        };
        this.output = (if this.mode == GrpcMode::TunMulti && count > 1 {
            let split = count.div_ceil(2);
            match chunk.split_at_checked(split) {
                Some((left, right)) => encode_message(
                    this.mode,
                    &[Bytes::copy_from_slice(left), Bytes::copy_from_slice(right)],
                    this.limits,
                ),
                None => encode_chunk(chunk, this.limits),
            }
        } else {
            encode_chunk(chunk, this.limits)
        })
        .map_err(|error| this.remember(GrpcIoError::Wire(error)))?;
        this.observe_buffers();
        // Ownership of precisely this prefix has transferred; a cancelled next
        // flush/write cannot lose it or submit it twice.
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_output(cx);
        this.observe_buffers();
        result
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.role.is_server() {
            if let Some(error) = &this.error {
                return Poll::Ready(Err(io::Error::new(error.kind(), Arc::clone(error))));
            }
            if matches!(
                this.request_end,
                Some(crate::GrpcRequestEnd::LocalEndSubmitted { .. })
            ) {
                return this.poll_submitted_request_drain(cx);
            }
        }
        if this.write_done {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(this.poll_output(cx))?;
        if !this.role.is_server()
            && let Some(reset) = this.send.send_state().remote_reset
        {
            // This fact comes only from the same stream's received RST frame.
            // A numeric poll_reset reason or an inactive API state is never
            // sufficient. check_wait above preserves cancellation/first error.
            let sent = this.send.send_state();
            if reset.reason == h2::Reason::NO_ERROR
                && reset.after_end_stream
                && this.has_remote_noerror_source()
                && this.read_done
                && this.completion == Some(ResponseCompletion::GrpcOk)
            {
                if sent.queued_data_bytes != 0
                    || sent.codec_pending_data_bytes != 0
                    || sent.discarded_data_bytes != 0
                {
                    return Poll::Ready(Err(this.remember(GrpcIoError::PendingUpload)));
                }
                this.record_request_end(crate::GrpcRequestEnd::PeerStoppedAfterCompleteResponse {
                    at: Instant::now(),
                });
                this.write_done = true;
                return Poll::Ready(Ok(()));
            }
            let error = this
                .send
                .send_error()
                .map_or_else(|| this.map_send_closed(), |error| this.map_h2_error(error));
            return Poll::Ready(Err(this.remember(error)));
        }
        let result = if this.role.is_server() {
            let mut trailers = http::HeaderMap::new();
            trailers.insert(
                http::header::HeaderName::from_static("grpc-status"),
                http::HeaderValue::from(this.server_status),
            );
            this.send.send_trailers(trailers)
        } else {
            this.send.send_data(Bytes::new(), true)
        };
        if let Err(error) = result {
            // The connection driver may have processed a reset between the
            // snapshot and send_data. Re-evaluate only the exact same guards;
            // never infer a successful local END from the failed API call.
            if !this.role.is_server() && this.send.send_state().remote_reset.is_some() {
                return Pin::new(this).poll_shutdown(cx);
            }
            let error = this.map_h2_error(error);
            return Poll::Ready(Err(this.remember(error)));
        }
        if this.role.is_server() {
            this.write_done = true;
            this.observe_buffers();
        } else {
            this.record_request_end(crate::GrpcRequestEnd::LocalEndSubmitted {
                at: Instant::now(),
            });
            return this.poll_submitted_request_drain(cx);
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for GrpcStream {
    fn drop(&mut self) {
        self.deadlines.detach();
        let abandoned = if self.role.is_server() {
            !self.write_done
        } else {
            !self.write_done || !self.read_done
        };
        if abandoned || !self.role.is_server() && self.error.is_some() {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}
