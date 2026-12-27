// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Scoped H1 packet-up with independently owned POST connections per XMUX entry.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant as TokioInstant;
use weneed_config_adapter::{
    Int32Range, NativeXhttpHeaderLimits, NativeXmuxCapacity, NativeXmuxPlan, OutboundHandlerPlan,
    StreamPlan, XhttpHttpVersion, XhttpMode,
};
use weneed_transport_core::PacketRetryPolicy;

use crate::vless_raw_io::RawIo;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use weneed_xhttp::xhttp_client_request::{
    PreparedRequestSet, XhttpDownloadStream, prepare_requests, resolve_fetch_headers,
    sample_native_xmux,
};
use weneed_xhttp::xhttp_packet_encode::encode_h1_packet;
use weneed_stream_transport::http1::{H1CodecError, H1CodecLimits, H1EncodedRequest};
use crate::xhttp_h1_outbound::{
    H1ConnectionIo, h1_request_codec, open_leg, prepare_endpoint, validate_alpn,
};
use crate::xhttp_h1_outbound::reuse::{Window, expiry, sample};
use weneed_xhttp::xhttp_packet_materialize::PacketRequestParts;
use weneed_xhttp::xhttp_packet_pipeline::{Direction, PacketFlight, PacketFlights, PostPacing};
use weneed_xhttp::xhttp_packet_request::{
    NativePacketLayout, PacketRequestTemplate, SystemPacketRequestRandom,
    XhttpStreamRequestTemplate,
};
use crate::xhttp_tcp_tasks::XhttpTcpTasks;
use crate::xhttp_post_response::Half;
use crate::{CancellationToken, PathLease, ResolverScope};

mod retirement;

type DialPost = Arc<
    dyn Fn(Instant) -> Pin<Box<dyn Future<Output = Result<RawIo, VlessRawFailure>> + Send>>
        + Send
        + Sync,
>;

pub struct Redial {
    connect: DialPost,
    tasks: Weak<XhttpTcpTasks>,
}

impl Redial {
    pub fn new(tasks: &Arc<XhttpTcpTasks>, connect: DialPost) -> Self {
        Self { connect, tasks: Arc::downgrade(tasks) }
    }
}

pub fn uses_native_upload(outbound: &OutboundHandlerPlan) -> bool {
    let Some(stream) = outbound.stream() else {
        return false;
    };
    crate::vless_raw_native::supports_xhttp_upload(outbound)
        && stream.xhttp().is_some_and(|xhttp| {
            xhttp.mode() == XhttpMode::PacketUp
                && xhttp
                    .native()
                    .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H1))
                    .is_some()
        })
}

pub struct Client {
    packet: Arc<PacketRequestTemplate>,
    download: XhttpStreamRequestTemplate,
    max_payload: usize,
    interval: Int32Range,
    depth: NonZeroUsize,
    head_budget: HeaderBudget,
    pool: Pool,
}

const DEFAULT_PIPELINE_DEPTH: NonZeroUsize = NonZeroUsize::MIN.saturating_add(29);

impl Client {
    /// Prepares a native HTTP/1.1 packet-up XHTTP client from `stream`.
    ///
    /// # Errors
    /// Returns a prepare error if XHTTP settings, XMUX limits, request templates, or
    /// header budgets are invalid.
    pub fn prepare(stream: &StreamPlan) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let xhttp = stream.xhttp().ok_or(invalid("XHTTP settings required"))?;
        let xmux = xhttp
            .native()
            .and_then(|plan| plan.xmux_for(XhttpHttpVersion::H1))
            .ok_or(invalid("H1 XMUX policy required"))?;
        let NativeXmuxCapacity::H1 {
            max_entries,
            max_connections_per_entry,
        } = xmux.capacity
        else {
            return Err(invalid("H1 XMUX entries required"));
        };
        let endpoint = prepare_endpoint(xhttp, stream.security())?;
        let headers =
            resolve_fetch_headers(xhttp).map_err(|_| invalid("invalid H1 XHTTP headers"))?;
        let (_, requests) = prepare_requests(xhttp, endpoint, headers, false)
            .map_err(|_| invalid("invalid H1 packet-up request templates"))?;
        let PreparedRequestSet::PacketUp {
            upload,
            download,
            max_payload_bytes,
            ..
        } = requests
        else {
            return Err(invalid("H1 packet-up required"));
        };
        let sample = |range| {
            sample_native_xmux(range).map_err(|_| invalid("cannot sample H1 XMUX capacity"))
        };
        let head_budget = HeaderBudget::new(xhttp.outbound_header_limits())?;
        let max_payload = if upload.carries_payload_in_headers() {
            max_payload_bytes.min(head_budget.application.unwrap_or(max_payload_bytes))
        } else {
            max_payload_bytes
        };
        Ok(Self {
            packet: upload,
            download,
            max_payload,
            interval: xhttp.stream_up().min_posts_interval_ms(),
            depth: xhttp
                .packet_pipeline_depth()
                .and_then(|depth| NonZeroUsize::new(depth.get() as usize))
                .unwrap_or(DEFAULT_PIPELINE_DEPTH),
            head_budget,
            pool: Pool {
                entries: Mutex::new(Vec::new()),
                max_entries: sample(max_entries)? as usize,
                max_connections_per_entry,
                scale_up: sample(xmux.scale_up_streams)?,
                independent: stream.xhttp_download().is_some(),
                xmux,
            },
        })
    }

    /// Reserves an XMUX entry slot for a packet-up session to `server`.
    ///
    /// # Errors
    /// Returns a failure if no entry can be reused or created within configured limits.
    pub fn reserve(
        &self,
        server: SocketAddr,
        scope: Option<ResolverScope>,
        allow_new: bool,
        tasks: &Arc<XhttpTcpTasks>,
    ) -> Result<Slot, VlessRawFailure> {
        self.pool.reserve((server, scope), allow_new, Arc::downgrade(tasks))
    }

    /// Checks out or establishes a reusable upload POST connection for `slot`.
    ///
    /// # Errors
    /// Returns a failure if cancelled, timed out, or dialing the upload connection fails.
    pub async fn prepare_upload(
        &self,
        mut slot: Slot,
        deadline: Instant,
        cancel: &CancellationToken,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<PreparedUpload, VlessRawFailure> {
        let post = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(failure(Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(failure(Kind::Deadline)),
            result = async {
                if let Some(excess) = slot.evicted.take() {
                    excess.finish().await;
                }
                slot.entry.checkout(self.pool.xmux, connect).await
            } => result?,
        };
        let path = post.socket().and_then(|socket| socket.io.network_lease().cloned());
        Ok(PreparedUpload { slot, post, path })
    }

    /// Opens an HTTP/1.1 packet-up session paired with a shared HTTP/1.1 download stream.
    ///
    /// # Errors
    /// Returns a failure if session generation, header-budget validation, or opening the
    /// download leg fails.
    pub async fn open_shared(
        &self,
        prepared: PreparedUpload,
        downlink: RawIo,
        redial: Redial,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<PacketIo, VlessRawFailure> {
        let budget = self
            .head_budget
            .application
            .map(|limit| (self.head_budget.codec, limit));
        let mut io = self.open(prepared, redial, async move |session| {
            open_leg(
                downlink,
                &self.download,
                session,
                false,
                || {},
                deadline,
                cancel,
                budget,
            )
            .await
            .map(crate::xhttp_h1_outbound::dedicated_download)
        })
        .await?;
        io.session.dedicated_h1 = true;
        Ok(io)
    }

    /// Opens an HTTP/1.1 packet-up session paired with a caller-provided download opener.
    ///
    /// # Errors
    /// Returns a failure if session generation, header-budget validation, or the download opener fails.
    pub async fn open(
        &self,
        prepared: PreparedUpload,
        redial: Redial,
        download: impl AsyncFnOnce(&str) -> Result<XhttpDownloadStream, VlessRawFailure>,
    ) -> Result<PacketIo, VlessRawFailure> {
        let session = self
            .packet
            .generate_session_id(&mut SystemPacketRequestRandom::new())
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &io::Error::other(error)))?;
        let PreparedUpload { mut slot, post, path } = prepared;
        if !slot.entry.owner.ptr_eq(&redial.tasks) {
            return Err(failure(Kind::Cancelled));
        }
        let mut sender = Sender {
            entry: Arc::clone(&slot.entry),
            xmux: self.pool.xmux,
            template: Arc::clone(&self.packet),
            session,
            sequence: 0,
            pacing: Arc::new(PostPacing::new(self.interval)),
            head_budget: self.head_budget,
            first_packet: None,
            first_post: Some(Box::new(post)),
            redial,
        };
        if self.head_budget.application.is_some() {
            let layout = sender
                .freeze(self.max_payload)
                .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
            self.head_budget
                .fit(&layout, &[0])
                .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
            sender.first_packet = Some(Box::new(layout));
        }
        let reader = download(&sender.session).await?;
        slot.commit();
        let flights = PacketFlights::new(self.depth);
        Ok(PacketIo {
            session: crate::vless_raw_io::XhttpSessionMetadata::new(
                weneed_xhttp::xhttp_client_request::XhttpClientMode::PacketUp, &sender.session, Some(Arc::clone(&flights)),
            ),
            reader,
            state: SendState::Ready(sender),
            max_payload: self.max_payload,
            path,
            flights,
            retirement: None,
            download_finished: false,
            slot,
        })
    }
}

type Peer = (SocketAddr, Option<ResolverScope>);

struct Pool {
    entries: Mutex<Vec<Arc<Entry>>>,
    max_entries: usize,
    max_connections_per_entry: u32,
    scale_up: u32,
    independent: bool,
    xmux: NativeXmuxPlan,
}

impl Pool {
    fn reserve(&self, peer: Peer, allow_new: bool, owner: Weak<XhttpTcpTasks>) -> Result<Slot, VlessRawFailure> {
        let mut entries = locked(&self.entries);
        let now = Instant::now();
        entries.retain(|entry| {
            let state = locked(&entry.state);
            state.flows != 0 || state.busy_uploads != 0
                || (entry.peer == peer && entry.owner.ptr_eq(&owner) && state.window.accepts(now, 0))
        });
        let reusable = entries
            .iter()
            .filter_map(|entry| {
                let state = locked(&entry.state);
                (entry.peer == peer
                    && entry.owner.ptr_eq(&owner)
                    && entry.can_admit(&state, now)
                    && (allow_new || state.flows != 0))
                    .then_some((entry, state.flows))
            })
            .min_by_key(|(_, flows)| *flows);
        let prefer_new =
            reusable.is_none_or(|(_, flows)| self.scale_up != 0 && flows >= self.scale_up);
        let entry = if allow_new
            && prefer_new
            && (self.max_entries == 0 || entries.len() < self.max_entries)
        {
            let entry = Arc::new(Entry::new(peer, now, self.xmux, self.max_connections_per_entry, self.independent, owner)?);
            entries.push(Arc::clone(&entry));
            entry
        } else if let Some((entry, _)) = reusable {
            Arc::clone(entry)
        } else {
            let renewed = entries.iter().filter_map(|entry| {
                let state = locked(&entry.state);
                (allow_new && entry.peer == peer && entry.owner.ptr_eq(&owner)
                    && state.window.can_rotate(now, 0) && entry.has_room(&state))
                    .then_some((entry, state.flows))
            }).min_by_key(|(_, flows)| *flows);
            let (entry, _) = renewed.ok_or_else(|| failure(Kind::Io(io::ErrorKind::WouldBlock)))?;
            Arc::clone(entry)
        };
        let mut state = locked(&entry.state);
        let rotate = state.window.can_rotate(now, 0);
        if rotate {
            state.window = Window::new(self.xmux, now, false)?;
        }
        if !entry.can_admit(&state, now) {
            return Err(failure(Kind::Io(io::ErrorKind::WouldBlock)));
        }
        state.flows += 1;
        state.uploaders += 1;
        let spare = entry.upload_capacity(state.flows).saturating_sub(state.busy_uploads);
        // Old requests may finish in flight. Retire their spare sockets,
        // without opening a second pool or borrowing its physical capacity.
        let evicted = retirement::Batch::detach(&entry, &mut state, if rotate { 0 } else { spare });
        state.window.reserve(0);
        drop(state);
        Ok(Slot {
            entry,
            committed: false,
            upload_ended: false,
            evicted,
        })
    }
}

struct Entry {
    peer: Peer,
    owner: Weak<XhttpTcpTasks>,
    state: Mutex<EntryState>,
    max_connections: u32,
    independent: bool,
    checkout_turn: tokio::sync::Mutex<()>,
    changed: Notify,
}

struct EntryState {
    flows: u32,
    uploaders: u32,
    window: Window,
    idle_uploads: Vec<PostSocket>,
    busy_uploads: usize,
}

impl Entry {
    fn new(peer: Peer, now: Instant, xmux: NativeXmuxPlan, max_connections: u32, independent: bool, owner: Weak<XhttpTcpTasks>) -> Result<Self, VlessRawFailure> {
        Ok(Self {
            peer,
            owner,
            state: Mutex::new(EntryState {
                flows: 0,
                uploaders: 0,
                window: Window::new(xmux, now, false)?,
                idle_uploads: Vec::new(),
                busy_uploads: 0,
            }),
            max_connections,
            independent,
            checkout_turn: tokio::sync::Mutex::new(()),
            changed: Notify::new(),
        })
    }

    fn can_admit(&self, state: &EntryState, now: Instant) -> bool {
        state.window.accepts(now, 0) && self.has_room(state)
    }

    fn has_room(&self, state: &EntryState) -> bool {
        state.flows < u32::MAX
            && state.busy_uploads.max(1) <= self.upload_capacity(state.flows.saturating_add(1))
    }

    fn upload_capacity(&self, flows: u32) -> usize {
        if self.max_connections == 0 {
            usize::MAX
        } else {
            let download_slots = if self.independent { 0 } else { flows };
            self.max_connections.saturating_sub(download_slots) as usize
        }
    }

    async fn checkout(
        self: &Arc<Self>,
        xmux: NativeXmuxPlan,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<CheckedPost, VlessRawFailure> {
        let mut connect = Some(connect);
        let mut refused = None;
        // Only selection is FIFO. Release the turn before dialing or serving a POST.
        let mut turn = self.checkout_turn.lock().await;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let checkout = {
                let mut state = locked(&self.state);
                let idle = state.idle_uploads.pop();
                if idle.is_some()
                    || (connect.is_some() && state.busy_uploads < self.upload_capacity(state.flows))
                {
                    state.busy_uploads += 1;
                    Some(CheckedPost {
                        entry: Arc::clone(self),
                        window: Arc::clone(state.window.identity()),
                        socket: idle,
                        state: PostState::Unused,
                    })
                } else if state.busy_uploads == 0 {
                    return Err(refused.unwrap_or_else(|| failure(Kind::Io(io::ErrorKind::WouldBlock))));
                } else {
                    None
                }
            };
            let Some(mut checkout) = checkout else {
                changed.await;
                continue;
            };
            drop(turn);
            if let Some(link) = checkout.socket.as_mut() {
                if link.before_handoff() {
                    return Ok(checkout);
                }
                if let Some(expired) = checkout.socket.take()
                    && !expired.revoked()
                {
                    retirement::finish_post(expired.io).await;
                }
                drop(checkout);
                turn = self.checkout_turn.lock().await;
                continue;
            }
            let Some(dial) = connect.take() else {
                return Err(failure(Kind::Internal));
            };
            match PostSocket::connect(xmux, dial).await {
                Ok(socket) => {
                    checkout.socket = Some(socket);
                    return Ok(checkout);
                }
                Err(error) if error.kind == Kind::Platform(crate::PlatformNetworkError::OutboundSocketLimit) => {
                    refused = Some(error);
                    drop(checkout);
                    turn = self.checkout_turn.lock().await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

pub struct Slot {
    entry: Arc<Entry>,
    committed: bool,
    upload_ended: bool,
    evicted: Option<retirement::Batch>,
}

impl Slot {
    fn commit(&mut self) {
        locked(&self.entry.state).window.settle(true, 0);
        self.committed = true;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let remaining = self.end_upload();
        let mut state = locked(&self.entry.state);
        state.flows -= 1;
        if !self.committed {
            state.window.settle(false, 0);
        }
        drop(state);
        self.entry.changed.notify_waiters();
        for batch in [self.evicted.take(), remaining].into_iter().flatten() {
            batch.release_after_cancel();
        }
    }
}

pub struct PreparedUpload {
    slot: Slot,
    post: CheckedPost,
    path: Option<PathLease>,
}

impl PreparedUpload {
    pub(crate) fn observe_parent(&self, facts: &crate::vless_raw_state::RawSessionFacts) {
        facts.observe_parent(|| {
            let entry = &self.slot.entry;
            let parent = Arc::downgrade(entry);
            let generation = Arc::clone(locked(&entry.state).window.identity());
            move || {
                parent.upgrade().is_some_and(|entry| {
                    let state = locked(&entry.state);
                    // A finite POST socket can rotate within this same GET.
                    // Only the logical entry owns the carrier reuse window.
                    Arc::ptr_eq(&generation, state.window.identity())
                        && state.window.accepts(Instant::now(), 0)
                })
            }
        });
    }
}

struct PostSocket {
    io: RawIo,
    requests: Option<u32>,
    reusable_until: Option<Instant>,
    idle_since: TokioInstant,
}

impl PostSocket {
    async fn connect(
        xmux: NativeXmuxPlan,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Self, VlessRawFailure> {
        let io = connect.await?;
        validate_alpn(&io)?;
        io.set_tcp_keepalive(xmux.keep_alive_secs);
        Ok(Self {
            io,
            requests: sample(xmux.max_requests)?,
            reusable_until: expiry(Instant::now(), xmux)?,
            idle_since: TokioInstant::now(),
        })
    }

    fn revoked(&self) -> bool {
        self.io.network_lease().is_some_and(PathLease::is_revoked)
            || self.io.is_tls_session_stale()
    }

    fn is_reusable(&self) -> bool {
        self.requests != Some(0)
            && self
                .reusable_until
                .is_none_or(|until| Instant::now() < until)
            && !self.revoked()
    }

    /// This connection has no outstanding HTTP response. Any already
    /// readable octet, EOF or error retires it before the next POST. Do
    /// not wait for readability or start a deferred TCP Fast Open dial.
    fn before_handoff(&mut self) -> bool {
        use weneed_xhttp::xhttp_h1_server::H1ServerTimeouts;

        if !self.is_reusable() || self.idle_since.elapsed() >= H1ServerTimeouts::default().idle() {
            return false;
        }
        if self.io.tcp_open_receipt().is_some() {
            return true;
        }
        let mut byte = [0; 1];
        let mut output = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(&mut self.io).poll_read(&mut cx, &mut output).is_pending()
    }
}

struct CheckedPost {
    entry: Arc<Entry>,
    window: Arc<()>,
    socket: Option<PostSocket>,
    state: PostState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PostState {
    Unused,
    Submitted,
    Reusable,
}

impl CheckedPost {
    fn socket(&self) -> Option<&PostSocket> {
        self.socket.as_ref()
    }

    fn recycle(mut self) {
        self.state = PostState::Reusable;
    }

    async fn finish(mut self, method: String, closes: bool, timeout: Duration) -> io::Result<()> {
        let Some(mut link) = self.socket.take() else {
            return Err(io::Error::other("H1 upload socket missing"));
        };
        let response = H1ConnectionIo::finish_post(link.io, method, timeout).await?;
        match response.connection {
            Ok(io) => {
                link.io = io;
                link.idle_since = TokioInstant::now();
                if let Some(requests) = &mut link.requests { *requests -= 1; }
                if !closes && response.reusable && link.is_reusable() {
                    self.socket = Some(link);
                    self.recycle();
                } else if !link.revoked() {
                    retirement::finish_post(link.io).await;
                }
            }
            Err(error) => {
                weneed_transport_core::diag_observe::note_lifecycle_event("xhttp:h1_post_connection_retired", || {
                    format!("status={} drain={:?}", response.status, error.kind())
                });
            }
        }
        if response.status != 200 {
            return Err(io::Error::new(io::ErrorKind::InvalidData,
                weneed_transport_core::PacketSendError::BadStatus(response.status)));
        }
        Ok(())
    }
}

impl Drop for CheckedPost {
    fn drop(&mut self) {
        if let Some(socket) = self.socket.take() {
            if self.state == PostState::Reusable && socket.is_reusable() {
                let mut state = locked(&self.entry.state);
                if state.uploaders != 0 && Arc::ptr_eq(state.window.identity(), &self.window) {
                    state.idle_uploads.push(socket);
                    state.busy_uploads -= 1;
                    drop(state);
                    self.entry.changed.notify_waiters();
                    return;
                }
            }
            // Never flush a partial or ambiguously submitted request on
            // cancellation. Only a clean TLS connection needs an async close.
            if self.state != PostState::Submitted && socket.io.has_standard_tls() && !socket.revoked() {
                retirement::Batch::checked_out(&self.entry, socket).release_after_cancel();
                return;
            }
            drop(socket);
        }
        locked(&self.entry.state).busy_uploads -= 1;
        self.entry.changed.notify_waiters();
    }
}

pub struct PacketIo {
    pub(crate) session: crate::vless_raw_io::XhttpSessionMetadata,
    reader: XhttpDownloadStream,
    state: SendState,
    max_payload: usize,
    path: Option<PathLease>,
    flights: Arc<PacketFlights>,
    slot: Slot,
    download_finished: bool,
    retirement: Option<retirement::PendingClose>,
}

impl PacketIo {
    // A drained upload can still be holding a live GET. Let concurrent
    // callers use its warm pool until the logical flow has really ended.
    fn poll_release(&mut self, cx: &mut Context<'_>, half: Half) -> Poll<io::Result<()>> {
        if !matches!(self.state, SendState::Closed) {
            return Poll::Ready(Ok(()));
        }
        if !self.download_finished && !self.slot.upload_ended {
            let entry = &self.slot.entry;
            if locked(&entry.state).window.accepts(Instant::now(), 0) {
                return Poll::Ready(Ok(()));
            }
            // An expired entry cannot accept a sibling. Return its socket
            // reservation before reporting the upload as drained.
        }
        if let Some(batch) = self.slot.end_upload() {
            self.retirement = Some(retirement::PendingClose::new(half, batch.finish()));
        }
        if let Some(closing) = self.retirement.as_mut() {
            if !closing.owned_by(half) {
                return Poll::Ready(Ok(()));
            }
            ready!(closing.poll(cx));
            self.retirement = None;
        }
        Poll::Ready(Ok(()))
    }

    #[must_use]
    pub fn network_lease(&self) -> Option<&PathLease> {
        self.path.as_ref()
    }
}

type PendingSend = Pin<Box<dyn Future<Output = io::Result<Sender>> + Send>>;

enum SendState {
    Ready(Sender),
    Sending(PendingSend),
    Closed,
}

impl AsyncRead for PacketIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.flights.observe(Direction::Read, cx)?;
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.download_finished {
            let before = output.remaining();
            ready!(Pin::new(self.reader.as_mut()).poll_read(cx, output))?;
            if output.remaining() != before {
                return Poll::Ready(Ok(()));
            }
            self.download_finished = true;
        }
        self.poll_release(cx, Half::Download)
    }
}

impl AsyncWrite for PacketIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        let flight = ready!(self.flights.reserve(cx))?;
        let SendState::Ready(mut sender) = std::mem::replace(&mut self.state, SendState::Closed)
        else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let maximum = data.len().min(self.max_payload);
        let Some(chunk) = data.get(..maximum) else {
            return Poll::Ready(Ok(0));
        };
        let (count, prepared) = sender
            .prepare(chunk)
            .map_err(|error| self.flights.fail(error))?;
        let flights = Arc::clone(&self.flights);
        self.state = SendState::Sending(Box::pin(async move {
            let cancellation = flights.cancellation().clone();
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(io::ErrorKind::Interrupted.into()),
                result = sender.send(prepared, flight, flights) => result,
            }
        }));
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flights.observe(Direction::Write, cx)?;
        if let SendState::Sending(work) = &mut self.state {
            let result = ready!(work.as_mut().poll(cx));
            self.state = SendState::Closed;
            self.state = SendState::Ready(result.map_err(|error| self.flights.fail(error))?);
        }
        Poll::Ready(self.flights.observe(Direction::Write, cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.flights.drained(cx))?;
        self.state = SendState::Closed;
        self.poll_release(cx, Half::Upload)
    }
}

impl Drop for PacketIo {
    fn drop(&mut self) {
        self.flights.cancellation().cancel();
    }
}

struct Sender {
    first_post: Option<Box<CheckedPost>>,
    entry: Arc<Entry>,
    xmux: NativeXmuxPlan,
    template: Arc<PacketRequestTemplate>,
    session: String,
    sequence: u64,
    pacing: Arc<PostPacing>,
    head_budget: HeaderBudget,
    first_packet: Option<Box<NativePacketLayout>>,
    redial: Redial,
}

impl Sender {
    fn freeze(&self, capacity: usize) -> io::Result<NativePacketLayout> {
        self.template
            .freeze_native_layout(
                &self.session,
                self.sequence,
                capacity,
                &mut SystemPacketRequestRandom::new(),
            )
            .map_err(io::Error::other)
    }

    fn prepare(&mut self, data: &[u8]) -> io::Result<(usize, PreparedPacket)> {
        if self.sequence == u64::MAX {
            return Err(io::Error::other(weneed_transport_core::PacketSendError::SequenceExhausted));
        }
        let layout = match self.first_packet.take() {
            Some(layout) => *layout,
            None => self.freeze(data.len())?,
        };
        let (count, encoded) = self.head_budget.fit(&layout, data)?;
        let policy = PacketRetryPolicy::standard();
        Ok((
            count,
            PreparedPacket {
                encoded,
                method: layout.method().to_owned(),
                write_timeout: policy.write_timeout(count),
                response_timeout: policy.response_timeout(),
            },
        ))
    }

    async fn checkout_post(&mut self, deadline: TokioInstant) -> io::Result<CheckedPost> {
        if let Some(mut post) = self.first_post.take() {
            if post.socket.as_mut().is_some_and(PostSocket::before_handoff) {
                return Ok(*post);
            }
            if let Some(expired) = post.socket.take()
                && !expired.revoked()
            {
                retirement::finish_post(expired.io).await;
            }
        }
        let registry = self
            .redial
            .tasks
            .upgrade()
            .ok_or(io::ErrorKind::Interrupted)?;
        let policy = PacketRetryPolicy::standard();
        let acquire = async {
            let mut attempt = 1;
            loop {
                let connect = (self.redial.connect)(deadline.into_std());
                let error = match self.entry.checkout(self.xmux, connect).await {
                    Ok(post) => return Ok(post),
                    Err(error) => error,
                };
                if !transient_dial(&error) {
                    return Err(io::Error::other(error));
                }
                let Some(delay) = policy.preflight_retry_delay(attempt) else {
                    weneed_transport_core::diag_observe::note_retry_exhausted("preflight_unavailable");
                    return Err(io::Error::other(error));
                };
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        };
        tokio::select! {
            biased;
            () = registry.stop().cancelled() => Err(io::ErrorKind::Interrupted.into()),
            () = tokio::time::sleep_until(deadline) => Err(io::ErrorKind::TimedOut.into()),
            result = acquire => result,
        }
    }

    async fn send(
        mut self,
        request: PreparedPacket,
        mut flight: PacketFlight,
        flights: Arc<PacketFlights>,
    ) -> io::Result<Self> {
        let pacing = Arc::clone(&self.pacing);
        let start = pacing.ready().await?;
        let deadline = TokioInstant::now() + request.write_timeout;
        let mut checkout = self.checkout_post(deadline).await?;
        let Some(link) = checkout.socket.as_mut() else {
            return Err(io::Error::other("connected H1 upload socket missing"));
        };
        tokio::time::timeout_at(deadline, async {
            flight.handoff();
            checkout.state = PostState::Submitted;
            link.io.write_all(request.encoded.bytes()).await?;
            link.io.flush().await
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        start.submitted();
        let tasks = self.redial.tasks.upgrade().ok_or(io::ErrorKind::Interrupted)?;
        let stop = tasks.stop().clone();
        let closes = request.encoded.connection_close();
        let PreparedPacket { method, response_timeout, .. } = request;
        tasks.launch(async move {
            let _flight = flight;
            let result = tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = flights.cancellation().cancelled() => return,
                result = checkout.finish(method, closes, response_timeout) => result,
            };
            if let Err(error) = result {
                flights.fail(error);
            }
        }).map_err(io::Error::other)?;
        self.sequence += 1;
        Ok(self)
    }
}

struct PreparedPacket {
    encoded: H1EncodedRequest,
    method: String,
    write_timeout: Duration,
    response_timeout: Duration,
}

#[derive(Clone, Copy)]
struct HeaderBudget {
    application: Option<usize>,
    codec: H1CodecLimits,
}

impl HeaderBudget {
    fn new(config: Option<NativeXhttpHeaderLimits>) -> Result<Self, VlessRawPrepareError> {
        let codec = h1_request_codec(config)?;
        Ok(Self {
            application: config.map(|limits| limits.application as usize),
            codec,
        })
    }

    fn fit(
        self,
        layout: &NativePacketLayout,
        data: &[u8],
    ) -> io::Result<(usize, H1EncodedRequest)> {
        layout.fit(data, |_, parts| {
            self.encode_within_budget(parts, layout.endpoint().authority())
        })
    }

    fn encode_within_budget(
        self,
        parts: &PacketRequestParts,
        authority: &str,
    ) -> io::Result<Option<H1EncodedRequest>> {
        let request = match encode_h1_packet(parts, authority, self.codec) {
            Ok(request) => request,
            Err(
                H1CodecError::HeadTooLarge
                | H1CodecError::TooManyHeaders
                | H1CodecError::BodyTooLarge,
            ) => {
                return Ok(None);
            }
            Err(error) => return Err(io::Error::other(error)),
        };
        if let Some(limit) = self.application {
            let marker = request
                .bytes()
                .windows(4)
                .position(|line| line == b"\r\n\r\n")
                .ok_or_else(|| {
                    io::Error::other("encoded H1 packet missing request head terminator")
                })?;
            // The application budget includes the request line and each field CRLF.
            if marker + 2 > limit {
                return Ok(None);
            }
        }
        Ok(Some(request))
    }
}

fn transient_dial(error: &VlessRawFailure) -> bool {
    use weneed_platform_net::{
        PlatformIoErrorKind as SocketError, PlatformNetworkError as NetworkError,
    };
    error.phase == Phase::Connect
        && matches!(
            error.kind,
            Kind::Io(
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
            ) | Kind::Platform(
                NetworkError::OutboundSocketLimit
                    | NetworkError::Connect {
                        kind: SocketError::ConnectionRefused
                            | SocketError::NetworkUnreachable
                            | SocketError::HostUnreachable
                            | SocketError::TimedOut,
                    }
            )
        )
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn failure(kind: Kind) -> VlessRawFailure {
    VlessRawFailure::new(Phase::Connect, kind)
}

#[cfg(test)]
#[path = "unit_tests/native_xhttp_h1_packet_tests.rs"]
mod tests;
