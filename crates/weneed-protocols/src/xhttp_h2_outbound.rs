// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native XHTTP request streams over scoped HTTP/2 connections.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::SendStream;
use h2::client::{ResponseFuture, SendRequest};
use http::{HeaderValue, Request, StatusCode, Version, header::ACCEPT_ENCODING};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Mutex, watch};
use weneed_config_adapter::{
    NativeXhttpDownloadPlan, NativeXmuxCapacity, NativeXmuxPlan, StreamSecurityPlan, XhttpMode,
};

use weneed_platform_net::connection_budget::{ConnectionBudget, ConnectionPermit};
use weneed_dns::h2_peer_settings::FirstServerSettingsIo;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use weneed_xhttp::xhttp_client_request::{
    materialize_stream_template_with_version, resolve_fetch_headers, sample_native_xmux,
};
use weneed_xhttp::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, SystemPacketRequestRandom, XhttpStreamRequestKind,
    XhttpStreamRequestTemplate,
};
use crate::{CancellationToken, PathLease, ResolverScope};
pub use crate::xhttp_tcp_tasks::XhttpTcpTasks as DriverRegistry;

const IDLE_GRACE: Duration = Duration::from_secs(2);
const PARENT_CLOSE_GRACE: Duration = Duration::from_secs(3);

#[path = "xhttp_h2_streaming_outbound.rs"]
mod streaming;
pub use streaming::{StreamingIo, UploadPlan, uses_native_upload};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Fixed,
    Packet,
}

type DialPacket = Arc<
    dyn Fn(Instant) -> Pin<Box<dyn Future<Output = Result<Reservation, VlessRawFailure>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct PacketRedial {
    dial: DialPacket,
    registry: Weak<DriverRegistry>,
}

impl PacketRedial {
    pub fn new(registry: &Arc<DriverRegistry>, dial: DialPacket) -> Self {
        Self { dial, registry: Arc::downgrade(registry) }
    }
}

pub enum NegotiatedTcp {
    Http1(Box<RawIo>),
    Http2 {
        upload: Reservation,
        download: Option<Reservation>,
    },
}

pub fn has_download(stream: &weneed_config_adapter::StreamPlan) -> bool {
    stream.xhttp_download().is_some_and(|leg| {
        leg.transport
            .native()
            .and_then(|plan| plan.xmux_for(weneed_config_adapter::XhttpHttpVersion::H2))
            .is_some()
    })
}

pub struct DownloadPlan {
    template: XhttpStreamRequestTemplate,
    pub pool: ParentPool,
}

pub struct ParentPool {
    security: Security,
    xmux: NativeXmuxPlan,
    max_header_list_size: u32,
    keep_alive: Option<Duration>,
    budget: Option<Arc<ConnectionBudget>>,
    scale_up: usize,
    max_streams: usize,
    parents: SyncMutex<PoolParents>,
}

type Peer = (SocketAddr, Option<ResolverScope>);

#[derive(Default)]
struct PoolParents {
    live: Vec<Weak<Parent>>,
    opening: HashMap<Peer, Weak<Mutex<()>>>,
}

enum Admission<'a, T> {
    Reused(T),
    Select(tokio::sync::MutexGuard<'a, ()>),
}

async fn enter_admission<T>(
    gate: &Mutex<()>,
    reuse: impl FnOnce() -> Option<T>,
) -> Admission<'_, T> {
    if let Ok(guard) = gate.try_lock() {
        return Admission::Select(guard);
    }
    if let Some(slots) = reuse() {
        return Admission::Reused(slots);
    }
    Admission::Select(gate.lock().await)
}

pub struct Dial<'a> {
    pub server: SocketAddr,
    pub scope: Option<ResolverScope>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
}

pub type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RawIo, VlessRawFailure>> + Send + 'a>>;

impl DownloadPlan {
    /// Prepares a native HTTP/2 XHTTP download plan from `leg`.
    ///
    /// # Errors
    /// Returns a prepare error if security, mode, headers, template, or XMUX limits are invalid.
    pub fn prepare(leg: &NativeXhttpDownloadPlan) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let security = Security::prepare(&leg.security)?;
        let settings = &leg.transport;
        let kind = match settings.mode() {
            XhttpMode::StreamUp => XhttpStreamRequestKind::StreamDown,
            XhttpMode::PacketUp => XhttpStreamRequestKind::PacketDown,
            _ => return Err(invalid("unexpected H2 download mode")),
        };
        Ok(Self {
            template: prepare_template(settings, security, kind)?,
            pool: ParentPool::prepare(settings, security)?,
        })
    }

    /// Opens an HTTP/2 XHTTP download stream on a reserved parent slot for `session`.
    ///
    /// # Errors
    /// Returns a failure if request materialization, header-budget validation, submission,
    /// cancellation, or the establishment deadline fails.
    pub async fn open(
        &self,
        reservation: Reservation,
        session: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<DownloadIo, VlessRawFailure> {
        open_download(&self.template, reservation, session, deadline, cancel).await
    }
}

async fn open_download(
    template: &XhttpStreamRequestTemplate,
    mut reservation: Reservation,
    session: &str,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<DownloadIo, VlessRawFailure> {
    let request = materialize(template, session)?;
    if let Some(configured) = template.header_limits()
        && !weneed_xhttp::xhttp_packet_encode::request_fits_header_budget(
            &request, configured, reservation.peer_header_limit(),
        )
    {
        return Err(failure(Kind::Io(io::ErrorKind::InvalidInput)));
    }
    let (response, _) = reservation.submit(request, true, deadline, cancel).await?;
    let path = reservation.parent().path.clone();
    Ok(DownloadIo {
        reader: ResponseReader::with_path(response, path),
        _slot: reservation,
    })
}

#[derive(Clone, Copy)]
enum Security {
    Plain,
    Tls,
    Reality,
}

impl Security {
    fn prepare(security: &StreamSecurityPlan) -> Result<Self, VlessRawPrepareError> {
        match security {
            StreamSecurityPlan::None => Ok(Self::Plain),
            StreamSecurityPlan::Tls(_) => Ok(Self::Tls),
            StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Client(_)) => {
                Ok(Self::Reality)
            }
            StreamSecurityPlan::Reality(_) => Err(VlessRawPrepareError::Unsupported(
                "H2 outbound transport security",
            )),
        }
    }

    fn scheme(self) -> PacketHttpScheme {
        match self {
            Self::Plain => PacketHttpScheme::Http,
            Self::Tls | Self::Reality => PacketHttpScheme::Https,
        }
    }

    fn accepts_alpn(self, alpn: Option<&[u8]>) -> bool {
        match self {
            Self::Plain => alpn.is_none(),
            Self::Tls => alpn == Some(b"h2"),
            // REALITY mirrors the target ALPN and accepts a post-auth ALPN mismatch.
            Self::Reality => true,
        }
    }
}

fn prepare_template(
    settings: &weneed_config_adapter::XhttpPlan,
    security: Security,
    kind: XhttpStreamRequestKind,
) -> Result<XhttpStreamRequestTemplate, VlessRawPrepareError> {
    let invalid = VlessRawPrepareError::Configuration;
    let endpoint = PacketHttpEndpoint::new(security.scheme(), settings.host())
        .map_err(|_| invalid("invalid H2 XHTTP authority"))?;
    let headers =
        resolve_fetch_headers(settings).map_err(|_| invalid("invalid H2 XHTTP headers"))?;
    XhttpStreamRequestTemplate::from_xhttp(settings, kind, endpoint, headers)
        .map_err(|_| invalid("invalid H2 XHTTP request"))
}

fn materialize(
    template: &XhttpStreamRequestTemplate,
    session: &str,
) -> Result<Request<()>, VlessRawFailure> {
    let mut request = materialize_stream_template_with_version(
        template,
        session,
        &mut SystemPacketRequestRandom::new(),
        Version::HTTP_2,
    )
    .map_err(|error| VlessRawFailure::io(Phase::Connect, &io::Error::other(error)))?;
    request
        .headers_mut()
        .entry(ACCEPT_ENCODING)
        .or_insert(HeaderValue::from_static("identity"));
    Ok(request)
}

impl ParentPool {
    fn prepare(
        settings: &weneed_config_adapter::XhttpPlan,
        security: Security,
    ) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let Some(xmux) = settings
            .native()
            .and_then(|plan| plan.xmux_for(weneed_config_adapter::XhttpHttpVersion::H2))
        else {
            return Err(invalid("native H2 requires an XMUX plan"));
        };
        let NativeXmuxCapacity::Multiplexed {
            max_connections,
            max_streams_per_connection,
        } = xmux.capacity
        else {
            return Err(invalid("H2 requires a connection limit"));
        };
        let sample = |range| {
            sample_native_xmux(range)
                .map_err(|_| invalid("cannot sample H2 download XMUX capacity"))
        };
        let max_header_list_size = settings
            .outbound_header_limits()
            .map_or(16 * 1024, |limits| limits.protocol);
        let keep_alive = (xmux.keep_alive_secs > 0)
            .then(|| Duration::from_secs(u64::from(xmux.keep_alive_secs)));
        Ok(Self {
            security,
            xmux,
            max_header_list_size,
            keep_alive,
            budget: ConnectionBudget::bounded(sample(max_connections)?),
            scale_up: sample(xmux.scale_up_streams)? as usize,
            max_streams: max_streams_per_connection as usize,
            parents: SyncMutex::new(PoolParents::default()),
        })
    }

    fn parents(&self) -> std::sync::MutexGuard<'_, PoolParents> {
        self.parents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn dial_gate(&self, dial: &Dial<'_>) -> Arc<Mutex<()>> {
        let mut parents = self.parents();
        parents.opening.retain(|_, gate| gate.strong_count() != 0);
        let gate = parents
            .opening
            .entry((dial.server, dial.scope))
            .or_default();
        if let Some(gate) = gate.upgrade() {
            return gate;
        }
        let current = Arc::new(Mutex::new(()));
        *gate = Arc::downgrade(&current);
        current
    }

    fn reuse_slots<const N: usize>(
        &self,
        dial: &Dial<'_>,
        slots: [SlotKind; N],
    ) -> Option<[Reservation; N]> {
        self.reusable(dial, &slots, None)?.reserve(slots).ok()
    }

    /// Reserves one HTTP/2 stream slot from a reusable or newly dialed parent connection.
    ///
    /// # Errors
    /// Returns a failure if pool admission, dialing, handshake, cancellation, or the deadline fails.
    pub async fn reserve(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        slot: SlotKind,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Reservation, VlessRawFailure> {
        self.reserve_request(registry, dial, slot, false, connect)
            .await
    }

    /// Negotiates ALPN over TCP and returns either a raw HTTP/1.1 connection or reserved HTTP/2 slots.
    ///
    /// # Errors
    /// Returns a failure if pool admission, dialing, ALPN validation, H2 handshake, cancellation,
    /// or the deadline fails.
    pub async fn negotiate<'a>(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        split: bool,
        upload_kind: SlotKind,
        mut connect: impl FnMut() -> ConnectFuture<'a>,
    ) -> Result<NegotiatedTcp, VlessRawFailure> {
        guard_reservation(registry, dial, async {
            let gate = self.dial_gate(dial);
            let _opening = match enter_admission(&gate, || {
                if split {
                    let [upload, download] =
                        self.reuse_slots(dial, [upload_kind, SlotKind::Fixed])?;
                    Some(NegotiatedTcp::Http2 {
                        upload,
                        download: Some(download),
                    })
                } else {
                    let [upload] = self.reuse_slots(dial, [upload_kind])?;
                    Some(NegotiatedTcp::Http2 {
                        upload,
                        download: None,
                    })
                }
            })
            .await
            {
                Admission::Reused(slots) => return Ok(slots),
                Admission::Select(guard) => guard,
            };
            let shared = split
                .then(|| self.reusable(dial, &[upload_kind, SlotKind::Fixed], None))
                .flatten();
            let reusable = shared
                .clone()
                .or_else(|| self.reusable(dial, &[upload_kind], None));
            let prefer_new = reusable
                .as_ref()
                .is_none_or(|parent| !self.below_watermark(parent));
            let physical = if prefer_new {
                self.physical_slot(reusable.is_none(), false).await
            } else {
                PhysicalSlot::Exhausted
            };
            let parent = if let PhysicalSlot::Admitted(physical) = physical {
                match connect().await {
                    Ok(io) => match (self.security, io.negotiated_alpn()) {
                        (Security::Reality, _) | (_, Some(b"h2")) => {
                            let parent = self.start(io, physical, registry, dial).await?;
                            self.parents().live.push(Arc::downgrade(&parent));
                            parent
                        }
                        (_, None | Some(b"http/1.1")) => {
                            return Ok(NegotiatedTcp::Http1(Box::new(io)));
                        }
                        _ => return Err(failure(Kind::ProtocolVersion)),
                    },
                    Err(error)
                        if error.kind
                            == Kind::Platform(crate::PlatformNetworkError::OutboundSocketLimit) =>
                    {
                        reusable.ok_or(error)?
                    }
                    Err(error) => return Err(error),
                }
            } else {
                reusable.ok_or_else(|| failure(Kind::Io(io::ErrorKind::WouldBlock)))?
            };
            if split {
                let (upload, download) = self
                    .complete_pair(
                        registry,
                        dial,
                        upload_kind,
                        PairCandidates {
                            primary: parent,
                            shared,
                        },
                        connect(),
                    )
                    .await?;
                Ok(NegotiatedTcp::Http2 {
                    upload,
                    download: Some(download),
                })
            } else {
                let [upload] = parent.reserve([upload_kind])?;
                Ok(NegotiatedTcp::Http2 {
                    upload,
                    download: None,
                })
            }
        })
        .await
    }

    /// Reserves a replacement packet-up HTTP/2 slot on an existing or newly dialed parent.
    ///
    /// # Errors
    /// Returns a failure if waiting for connection capacity, dialing, H2 handshake, cancellation,
    /// or the deadline fails.
    pub async fn rotate_packet(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Reservation, VlessRawFailure> {
        self.reserve_request(registry, dial, SlotKind::Packet, true, connect)
            .await
    }

    async fn reserve_request(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        slot: SlotKind,
        wait_for_connection: bool,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Reservation, VlessRawFailure> {
        guard_reservation(registry, dial, async {
            let gate = self.dial_gate(dial);
            let _opening = match enter_admission(&gate, || self.reuse_slots(dial, [slot])).await {
                Admission::Reused([slot]) => return Ok(slot),
                Admission::Select(guard) => guard,
            };
            let reusable = self.reusable(dial, &[slot], None);
            let parent = self
                .select_parent(registry, dial, reusable, wait_for_connection, connect)
                .await?;
            let [slot] = parent.reserve([slot])?;
            Ok(slot)
        })
        .await
    }

    /// Reserves paired upload and download HTTP/2 slots across one or two pooled parents.
    ///
    /// # Errors
    /// Returns a failure if pool admission, dialing, H2 handshake, cancellation, or the deadline fails.
    pub async fn reserve_pair<'a>(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        upload_slot: SlotKind,
        mut connect: impl FnMut() -> ConnectFuture<'a>,
    ) -> Result<(Reservation, Reservation), VlessRawFailure> {
        guard_reservation(registry, dial, async {
            let gate = self.dial_gate(dial);
            let _opening = match enter_admission(&gate, || {
                self.reuse_slots(dial, [upload_slot, SlotKind::Fixed])
            })
            .await
            {
                Admission::Reused([upload, download]) => return Ok((upload, download)),
                Admission::Select(guard) => guard,
            };
            let slots = [upload_slot, SlotKind::Fixed];
            let shared = self.reusable(dial, &slots, None);
            let reusable = shared
                .clone()
                .or_else(|| self.reusable(dial, &[upload_slot], None));
            let parent = self
                .select_parent(registry, dial, reusable, false, connect())
                .await?;
            self.complete_pair(
                registry,
                dial,
                upload_slot,
                PairCandidates {
                    primary: parent,
                    shared,
                },
                connect(),
            )
            .await
        })
        .await
    }

    async fn complete_pair(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        upload_slot: SlotKind,
        candidates: PairCandidates,
        connect: ConnectFuture<'_>,
    ) -> Result<(Reservation, Reservation), VlessRawFailure> {
        let PairCandidates {
            primary: parent,
            shared,
        } = candidates;
        let slots = [upload_slot, SlotKind::Fixed];
        if let Ok([upload, download]) = parent.reserve(slots) {
            return Ok((upload, download));
        }
        if let Some(shared) = shared
            && !Arc::ptr_eq(&shared, &parent)
            && let Ok([upload, download]) = shared.reserve(slots)
        {
            return Ok((upload, download));
        }
        let [upload] = parent.reserve([upload_slot])?;
        let reusable = self.reusable(dial, &[SlotKind::Fixed], Some(&parent));
        let secondary = self
            .select_parent(registry, dial, reusable, false, connect)
            .await?;
        let [download] = secondary.reserve([SlotKind::Fixed])?;
        Ok((upload, download))
    }

    fn reusable(
        &self,
        dial: &Dial<'_>,
        slots: &[SlotKind],
        exclude: Option<&Arc<Parent>>,
    ) -> Option<Arc<Parent>> {
        let mut parents = self.parents();
        parents.live.retain(|parent| parent.strong_count() != 0);
        parents
            .live
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|parent| {
                exclude.is_none_or(|exclude| !Arc::ptr_eq(parent, exclude))
                    && parent.server == dial.server
                    && parent.scope == dial.scope
                    && parent.available(slots)
            })
            .min_by_key(|parent| parent.active.borrow().flows)
    }

    async fn select_parent(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        reusable: Option<Arc<Parent>>,
        wait_for_connection: bool,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        let prefer_new = reusable
            .as_ref()
            .is_none_or(|parent| !self.below_watermark(parent));
        let physical = if prefer_new {
            self.physical_slot(reusable.is_none(), wait_for_connection)
                .await
        } else {
            PhysicalSlot::Exhausted
        };
        if let PhysicalSlot::Admitted(physical) = physical {
            let io = match connect.await {
                Err(error)
                    if error.kind
                        == Kind::Platform(crate::PlatformNetworkError::OutboundSocketLimit) =>
                {
                    return reusable.ok_or(error);
                }
                result => result?,
            };
            let parent = self.start(io, physical, registry, dial).await?;
            self.parents().live.push(Arc::downgrade(&parent));
            Ok(parent)
        } else {
            reusable.ok_or_else(|| failure(Kind::Io(io::ErrorKind::WouldBlock)))
        }
    }

    fn below_watermark(&self, parent: &Parent) -> bool {
        self.scale_up == 0 || parent.active.borrow().flows < self.scale_up
    }

    async fn physical_slot(
        &self,
        no_reusable_parent: bool,
        wait_for_connection: bool,
    ) -> PhysicalSlot {
        let Some(budget) = &self.budget else {
            return PhysicalSlot::Admitted(None);
        };
        // A retiring socket still owns physical capacity until its actual close completes.
        let retiring = || {
            self.parents()
                .live
                .iter()
                .filter_map(Weak::upgrade)
                .any(|parent| parent.should_retire(&parent.limits()))
        };
        if no_reusable_parent && (wait_for_connection || retiring()) {
            PhysicalSlot::Admitted(Some(budget.wait_reserve().await))
        } else {
            budget.reserve().map_or(PhysicalSlot::Exhausted, |permit| PhysicalSlot::Admitted(Some(permit)))
        }
    }

    async fn start(
        &self,
        mut io: RawIo,
        physical: Option<ConnectionPermit>,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        if !self.security.accepts_alpn(io.negotiated_alpn()) {
            return Err(failure(Kind::ProtocolVersion));
        }
        io.enable_xhttp_h2_peer_eof();
        let path = io.network_lease().cloned();
        let tls_guard = io.effective_tls_session_guard();
        let outer_plaintext =
            weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
        let max_send_data_frame =
            crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
        let (io, activity) = weneed_stream_transport::grpc_activity::H2ActivityIo::new(
            io,
            weneed_stream_transport::grpc_activity::H2ReadRole::Client,
        );
        let (io, settings) = FirstServerSettingsIo::new(io);
        let mut h2_builder = h2::client::Builder::new();
        crate::h2_receive_windows::configure_data_plane_client(&mut h2_builder)
            .max_header_list_size(self.max_header_list_size);
        if let Some(cap) =
            crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
        {
            h2_builder.max_send_frame_size(cap);
        }
        let (sender, mut driver) = h2_builder
            .handshake(io)
            .await
            .map_err(|error| h2_failure_with_path(path.as_ref(), error))?;
        tokio::select! {
            settings = settings => settings.map_err(|_| {
                if path.as_ref().is_some_and(PathLease::is_revoked) {
                    failure(Kind::Cancelled)
                } else {
                    failure(Kind::ProtocolVersion)
                }
            })?,
            result = &mut driver => return Err(match result {
                Err(error) => h2_failure_with_path(path.as_ref(), error),
                Ok(()) => failure(Kind::Io(io::ErrorKind::UnexpectedEof)),
            }),
        }
        if path.as_ref().is_some_and(PathLease::is_revoked) {
            return Err(failure(Kind::Cancelled));
        }
        let mut keepalive = self
            .keep_alive
            .map(|interval| {
                let ping = driver
                    .ping_pong()
                    .ok_or_else(|| failure(Kind::Internal))?;
                weneed_stream_transport::grpc_activity::H2Keepalive::new(
                    ping,
                    activity,
                    Some(interval),
                    interval.max(Duration::from_secs(15)),
                )
                .map_err(|_| failure(Kind::Internal))
            })
            .transpose()?;
        let sample = |range| sample_native_xmux(range).map_err(|_| failure(Kind::Internal));
        let uses = sample(self.xmux.max_reuse_times)?;
        let requests = sample(self.xmux.max_requests)?;
        let seconds = sample(self.xmux.max_reusable_secs)?;
        let reusable_until = if seconds == 0 {
            None
        } else {
            Some(
                Instant::now()
                    .checked_add(Duration::from_secs(u64::from(seconds)))
                    .ok_or_else(|| failure(Kind::Internal))?,
            )
        };
        let parent = Arc::new(Parent {
            sender: SyncMutex::new(Some(sender)),
            path,
            tls_guard,
            max_send_data_frame,
            server: dial.server,
            scope: dial.scope,
            max_streams: self.max_streams,
            active: watch::Sender::new(Active::default()),
            alive: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            limits: SyncMutex::new(Limits {
                uses: (uses != 0).then_some(uses),
                requests: (requests != 0).then_some(requests),
                reusable_until,
            }),
        });
        let guard = ParentDriver(Arc::clone(&parent));
        let stop = registry.stop().clone();
        registry.launch_h2_driver(async move {
            let _physical = physical;
            tokio::pin!(driver);
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return Ok(()),
                    () = wait_for_path(guard.0.path.as_ref()) => return Ok(()),
                    () = guard.0.wait_idle() => break,
                    result = &mut driver => return driver_result(guard.0.path.as_ref(), result),
                    event = std::future::poll_fn(|cx| match keepalive.as_mut() {
                        Some(ka) => ka.poll_event(cx, true),
                        None => Poll::Pending,
                    }), if keepalive.is_some() => { event.map_err(io::Error::other)?; }
                }
            }
            // Releasing the final sender starts h2's own GOAWAY and TLS shutdown.
            // Admitted streams keep their parent until the original response drains.
            drop(keepalive);
            guard.0.sender_lock().take();
            driver.as_mut().get_mut().enable_peer_close_wait();
            tokio::select! {
                biased;
                () = stop.cancelled() => Ok(()),
                () = wait_for_path(guard.0.path.as_ref()) => Ok(()),
                result = tokio::time::timeout(PARENT_CLOSE_GRACE, &mut driver) => {
                    let result = result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
                    driver_result(guard.0.path.as_ref(), result)
                }
            }
        })?;
        Ok(parent)
    }
}

impl Drop for ParentPool {
    fn drop(&mut self) {
        for parent in self.parents().live.iter().filter_map(Weak::upgrade) {
            parent.drain();
        }
    }
}

async fn guard_reservation<T>(
    registry: &DriverRegistry,
    dial: &Dial<'_>,
    operation: impl Future<Output = Result<T, VlessRawFailure>>,
) -> Result<T, VlessRawFailure> {
    tokio::select! {
        biased;
        () = registry.stop().cancelled() => Err(failure(Kind::Cancelled)),
        () = dial.cancel.cancelled() => Err(failure(Kind::Cancelled)),
        () = tokio::time::sleep_until(dial.deadline.into()) => Err(failure(Kind::Deadline)),
        result = operation => result,
    }
}

struct Limits {
    uses: Option<u32>,
    requests: Option<u32>,
    reusable_until: Option<Instant>,
}

impl Limits {
    fn expired(&self) -> bool {
        self.reusable_until
            .is_some_and(|expiry| Instant::now() >= expiry)
    }

    fn available(&self, slots: usize) -> bool {
        self.uses != Some(0)
            && self
                .requests
                .is_none_or(|remaining| remaining as usize >= slots)
            && !self.expired()
    }
}

struct PairCandidates {
    primary: Arc<Parent>,
    shared: Option<Arc<Parent>>,
}

enum PhysicalSlot {
    Admitted(Option<ConnectionPermit>),
    Exhausted,
}

#[derive(Clone, Copy, Default)]
struct Active {
    requests: usize,
    flows: usize,
    packet_writers: usize,
    posts: usize,
}

struct Parent {
    sender: SyncMutex<Option<SendRequest<Bytes>>>,
    path: Option<PathLease>,
    tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
    max_send_data_frame: Option<usize>,
    server: SocketAddr,
    scope: Option<ResolverScope>,
    max_streams: usize,
    active: watch::Sender<Active>,
    alive: AtomicBool,
    draining: AtomicBool,
    limits: SyncMutex<Limits>,
}

impl Parent {
    fn sender_lock(&self) -> std::sync::MutexGuard<'_, Option<SendRequest<Bytes>>> {
        self.sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sender(&self) -> Option<SendRequest<Bytes>> {
        self.sender_lock().clone()
    }

    fn limits(&self) -> std::sync::MutexGuard<'_, Limits> {
        self.limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_tls_stale(&self) -> bool {
        self.tls_guard
            .as_ref()
            .is_some_and(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard::is_stale)
    }

    fn can_submit(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && self.path.as_ref().is_none_or(|path| !path.is_revoked())
            && !self.is_tls_stale()
    }

    fn accepts_new_streams(&self) -> bool {
        if self.draining.load(Ordering::Acquire) {
            return false;
        }
        // A received GOAWAY can leave existing streams usable while h2 rejects new IDs.
        let Some(mut sender) = self.sender() else {
            return false;
        };
        if let Poll::Ready(Err(_)) =
            sender.poll_ready(&mut Context::from_waker(std::task::Waker::noop()))
        {
            self.drain();
            return false;
        }
        true
    }

    fn has_slots(&self, slots: usize, includes_post: bool) -> bool {
        let active = *self.active.borrow();
        // An idle packet writer shares one guaranteed upload opportunity with other writers.
        let progress =
            usize::from(active.packet_writers != 0 && active.posts == 0 && !includes_post);
        let needed = active.requests.saturating_add(slots + progress);
        self.can_submit()
            && self.accepts_new_streams()
            && (self.max_streams == 0 || needed <= self.max_streams)
            && self
                .sender_lock()
                .as_ref()
                .is_some_and(|sender| needed <= sender.current_max_send_streams())
    }

    fn drain(&self) {
        self.draining.store(true, Ordering::Release);
        self.active.send_modify(|_| {});
    }

    fn available(&self, slots: &[SlotKind]) -> bool {
        self.has_slots(slots.len(), slots.contains(&SlotKind::Packet))
            && self.limits().available(slots.len())
    }

    fn reserve<const N: usize>(
        self: &Arc<Self>,
        slots: [SlotKind; N],
    ) -> Result<[Reservation; N], VlessRawFailure> {
        let requests_to_claim = u32::try_from(N).map_err(|_| failure(Kind::Internal))?;
        let mut limits = self.limits();
        let has_packet = slots.contains(&SlotKind::Packet);
        if !limits.available(N) || !self.has_slots(N, has_packet) {
            return Err(failure(Kind::Io(io::ErrorKind::WouldBlock)));
        }
        self.active.send_modify(|active| {
            active.requests += N;
            active.flows += 1;
            if has_packet {
                active.packet_writers += 1;
                active.posts += 1;
            }
        });
        if let Some(uses) = &mut limits.uses {
            *uses -= 1;
        }
        if let Some(requests) = &mut limits.requests {
            *requests -= requests_to_claim;
        }
        let flow = Arc::new(FlowUse {
            parent: Arc::clone(self),
            submitted: AtomicBool::new(false),
        });
        Ok(slots.map(|kind| Reservation {
            flow: Arc::clone(&flow),
            kind,
            held: true,
            sent: false,
            packet_writer: kind == SlotKind::Packet,
        }))
    }

    fn should_retire(&self, limits: &Limits) -> bool {
        let active = *self.active.borrow();
        active.requests == 0
            && (self.draining.load(Ordering::Acquire)
                || self.is_tls_stale()
                || limits.requests == Some(0)
                || limits.expired()
                || (active.flows == 0 && !limits.available(1)))
    }

    async fn wait_idle(&self) {
        let mut active = self.active.subscribe();
        loop {
            let observed = *active.borrow_and_update();
            if observed.requests == 0 {
                let limits = self.limits();
                if self.should_retire(&limits) {
                    self.alive.store(false, Ordering::Release);
                    return;
                }
            }
            if observed.flows == 0 {
                tokio::select! {
                    _ = active.changed() => {},
                    () = tokio::time::sleep(IDLE_GRACE) => {
                        let _limits = self.limits();
                        if self.active.borrow().flows == 0 {
                            self.alive.store(false, Ordering::Release);
                            return;
                        }
                    },
                }
            } else {
                let _ = active.changed().await;
            }
        }
    }
}

struct ParentDriver(Arc<Parent>);

impl Drop for ParentDriver {
    fn drop(&mut self) {
        self.0.alive.store(false, Ordering::Release);
        self.0.active.send_modify(|_| {});
    }
}

struct FlowUse {
    parent: Arc<Parent>,
    submitted: AtomicBool,
}

impl Drop for FlowUse {
    fn drop(&mut self) {
        let mut limits = self.parent.limits();
        if !self.submitted.load(Ordering::Acquire)
            && let Some(uses) = &mut limits.uses
        {
            *uses += 1;
        }
        self.parent.active.send_modify(|active| active.flows -= 1);
    }
}

pub struct Reservation {
    flow: Arc<FlowUse>,
    kind: SlotKind,
    held: bool,
    sent: bool,
    packet_writer: bool,
}

impl Reservation {
    /// The session retains one writer registration while its requests own
    /// independent permits. Idle writers keep a progress slot available.
    fn split_packet_writer(&mut self) -> Self {
        debug_assert!(self.kind == SlotKind::Packet && self.packet_writer);
        self.packet_writer = false;
        let mut writer = self.packet_request();
        writer.packet_writer = true;
        writer
    }

    fn packet_request(&self) -> Self {
        debug_assert!(self.kind == SlotKind::Packet);
        Self {
            flow: Arc::clone(&self.flow),
            kind: SlotKind::Packet,
            held: false,
            sent: false,
            packet_writer: false,
        }
    }

    fn parent(&self) -> &Parent {
        &self.flow.parent
    }

    fn peer_header_limit(&self) -> Option<u64> {
        self.parent()
            .sender_lock()
            .as_ref()?
            .peer_max_header_list_size()
            .map(u64::from)
    }

    async fn submit(
        &mut self,
        request: Request<()>,
        end: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), VlessRawFailure> {
        let candidate = self
            .parent()
            .sender()
            .ok_or_else(|| failure(Kind::Cancelled))?;
        let path = self.parent().path.clone();
        let sender = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(failure(Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(failure(Kind::Deadline)),
            sender = candidate.ready() => sender.map_err(|error| h2_failure_with_path(path.as_ref(), error))?,
        };
        if cancel.is_cancelled()
            || self
                .parent()
                .path
                .as_ref()
                .is_some_and(PathLease::is_revoked)
        {
            return Err(failure(Kind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(failure(Kind::Deadline));
        }
        self.submit_ready(sender, request, end)
    }

    async fn submit_packet(
        &mut self,
        request: Request<()>,
        end: bool,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), VlessRawFailure> {
        debug_assert!(self.kind == SlotKind::Packet && self.held && !self.sent);
        let path = self.parent().path.clone();
        let sender = self
            .parent()
            .sender()
            .ok_or_else(|| failure(Kind::Cancelled))?
            .ready()
            .await
            .map_err(|error| h2_failure_with_path(path.as_ref(), error))?;
        self.submit_ready(sender, request, end)
    }

    /// A completed packet leaves no reservation. Returns false when its parent must rotate.
    async fn reserve_next_packet(&mut self) -> Result<bool, VlessRawFailure> {
        debug_assert!(self.kind == SlotKind::Packet);
        if self.held {
            return Ok(true);
        }
        let parent = &self.flow.parent;
        let mut changes = parent.active.subscribe();
        loop {
            drop(changes.borrow_and_update());
            {
                let mut limits = parent.limits();
                if parent.path.as_ref().is_some_and(PathLease::is_revoked) {
                    return Err(failure(Kind::Cancelled));
                }
                if !parent.accepts_new_streams() || limits.expired() || limits.requests == Some(0) {
                    return Ok(false);
                }
                if !parent.alive.load(Ordering::Acquire) {
                    return Err(failure(Kind::Cancelled));
                }
                if parent.max_streams == 0 || parent.active.borrow().requests < parent.max_streams {
                    if let Some(requests) = &mut limits.requests {
                        *requests -= 1;
                    }
                    parent.active.send_modify(|active| {
                        active.requests += 1;
                        active.posts += 1;
                    });
                    self.held = true;
                    return Ok(true);
                }
            }
            changes
                .changed()
                .await
                .map_err(|_| failure(Kind::Cancelled))?;
        }
    }

    fn submit_ready(
        &mut self,
        mut sender: SendRequest<Bytes>,
        request: Request<()>,
        end: bool,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), VlessRawFailure> {
        let path = self.parent().path.as_ref();
        if path.is_some_and(PathLease::is_revoked) {
            return Err(failure(Kind::Cancelled));
        }
        debug_assert!(self.held && !self.sent);
        let streams = sender
            .send_request(request, end)
            .map_err(|error| h2_failure_with_path(path, error))?;
        self.sent = true;
        self.flow.submitted.store(true, Ordering::Release);
        Ok(streams)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut limits = self.parent().limits();
        if self.held
            && !self.sent
            && let Some(requests) = &mut limits.requests
        {
            *requests += 1;
        }
        self.parent().active.send_modify(|active| {
            if self.held {
                active.requests -= 1;
            }
            if self.kind == SlotKind::Packet {
                active.packet_writers -= usize::from(self.packet_writer);
                active.posts -= usize::from(self.held);
            }
        });
    }
}

enum ReadState {
    Headers(ResponseFuture),
    Body(h2::RecvStream),
    End,
    Revoked,
    Failed(io::ErrorKind),
}

pub struct DownloadIo {
    reader: ResponseReader,
    _slot: Reservation,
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

struct ResponseReader {
    state: ReadState,
    buffered: Bytes,
    path: Option<PathLease>,
    #[cfg(test)]
    trailers: Option<http::HeaderMap>,
}

impl ResponseReader {
    #[cfg(test)]
    fn new(response: ResponseFuture) -> Self {
        Self::with_path(response, None)
    }

    fn with_path(response: ResponseFuture, path: Option<PathLease>) -> Self {
        Self {
            state: ReadState::Headers(response),
            buffered: Bytes::new(),
            path,
            #[cfg(test)]
            trailers: None,
        }
    }
}

impl ResponseReader {
    fn poll_response(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        while this.buffered.is_empty() {
            let path = this.path.as_ref();
            match &mut this.state {
                ReadState::Headers(headers) => {
                    let result = ready!(Pin::new(headers).poll(cx))
                        .map_err(|error| map_h2_io_error(path, error));
                    let response = result?;
                    if response.status() != StatusCode::OK {
                        return Poll::Ready(Err(io::Error::other(
                            weneed_transport_core::PacketSendError::BadStatus(
                                response.status().as_u16(),
                            ),
                        )));
                    }
                    this.state = ReadState::Body(response.into_body());
                }
                ReadState::Body(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(bytes)) => {
                        body.flow_control()
                            .release_capacity(bytes.len())
                            .map_err(|error| map_h2_io_error(path, error))?;
                        this.buffered = bytes;
                    }
                    Some(Err(error)) => {
                        return Poll::Ready(Err(map_h2_io_error(path, error)));
                    }
                    None => {
                        let trailers = ready!(body.poll_trailers(cx));
                        let trailers = trailers.map_err(|error| map_h2_io_error(path, error))?;
                        this.state = ReadState::End;
                        #[cfg(test)]
                        {
                            this.trailers = trailers;
                        }
                        #[cfg(not(test))]
                        {
                            drop(trailers);
                        }
                    }
                },
                ReadState::End => return Poll::Ready(Ok(())),
                ReadState::Revoked => return Poll::Ready(Err(invalidated_path())),
                ReadState::Failed(kind) => return Poll::Ready(Err((*kind).into())),
            }
        }
        let count = output.remaining().min(this.buffered.len());
        output.put_slice(&this.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = self.poll_response(cx, output);
        if let Poll::Ready(Err(error)) = &result {
            // Keep the original error (including a peer RST) on first
            // delivery. Repeated reads must never synthesize clean EOF.
            self.state = match error.get_ref() {
                Some(cause) if cause.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>() => {
                    ReadState::Revoked
                }
                _ => ReadState::Failed(error.kind()),
            };
        }
        result
    }
}

fn invalidated_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        crate::vless_raw_state::NetworkPathLeaseInvalidated,
    )
}

fn revoked_path(path: Option<&PathLease>) -> bool {
    let Some(path) = path.filter(|lease| lease.is_revoked()) else {
        return false;
    };
    path.observe_cancellation(crate::NetworkOwnerKind::RawIo);
    true
}

fn driver_result(path: Option<&PathLease>, result: Result<(), h2::Error>) -> io::Result<()> {
    match result {
        // NetworkRawIo can stop the driver before the token wakes this
        // supervisor. Protocol errors and unrelated close errors still count.
        Err(error) if error.get_io().is_some_and(|e| e.kind() == io::ErrorKind::ConnectionAborted)
            && revoked_path(path) => Ok(()),
        other => other.map_err(io::Error::other),
    }
}

pub(super) fn map_h2_io_error(path: Option<&PathLease>, error: h2::Error) -> io::Error {
    if error.is_io() && revoked_path(path) {
        return invalidated_path();
    }
    io::Error::other(error)
}

pub(super) fn map_h2_send_closed(path: Option<&PathLease>) -> io::Error {
    if revoked_path(path) {
        return invalidated_path();
    }
    io::ErrorKind::BrokenPipe.into()
}

fn h2_failure_with_path(path: Option<&PathLease>, error: h2::Error) -> VlessRawFailure {
    if error.is_io() && revoked_path(path) {
        return failure(Kind::Cancelled);
    }
    h2_failure(error)
}

async fn wait_for_path(path: Option<&PathLease>) {
    if let Some(path) = path {
        path.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn failure(kind: Kind) -> VlessRawFailure {
    VlessRawFailure::new(Phase::Connect, kind)
}

fn h2_failure(error: h2::Error) -> VlessRawFailure {
    VlessRawFailure::io(Phase::Connect, &io::Error::other(error))
}

#[cfg(test)]
#[path = "unit_tests/native_xhttp_h2_pool_tests.rs"]
mod pool_tests;

#[cfg(test)]
mod tests {
    use super::{ResponseReader, Security};
    use tokio::io::AsyncRead;

    #[test]
    fn xhttp_h2_security_accepts_alpn_skips_post_auth_rejection_on_reality() {
        for (alpn, plain, tls, reality) in [
            (None, true, false, true),
            (Some(b"".as_slice()), false, false, true),
            (Some(b"h2".as_slice()), false, true, true),
            (Some(b"http/1.1".as_slice()), false, false, true),
            (Some(b"h3".as_slice()), false, false, true),
        ] {
            assert_eq!(Security::Plain.accepts_alpn(alpn), plain);
            assert_eq!(Security::Tls.accepts_alpn(alpn), tls);
            assert_eq!(Security::Reality.accepts_alpn(alpn), reality);
        }
    }

    #[tokio::test]
    async fn xhttp_h2_response_reader_preserves_path_lease_cancellation() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let authority = crate::NetworkAuthority::from_snapshot(
                weneed_platform_net::network_authority::NetworkSourceSnapshot {
                    source_epoch: 1,
                    accepted_sequence: 1,
                    default_ipv4: Some(weneed_platform_net::network_authority::PathId(1)),
                    paths: vec![weneed_platform_net::network_authority::NetworkPath::new(
                        weneed_platform_net::network_authority::PathId(1),
                        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                    )],
                    resolver_view: 1,
                },
            )
            .expect("initial network snapshot should succeed");
            let candidate = authority
                .begin_candidate()
                .expect("candidate should be issued");
            let lease = authority
                .commit_candidate(candidate)
                .expect("candidate path lease should commit");
            authority
                .publish_candidate(&lease)
                .expect("candidate path lease should publish");
            let (client, server) = tokio::io::duplex(4096);
            let peer = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server)
                    .await
                    .expect("server h2 handshake should succeed");
                let (_req, mut respond) = conn
                    .accept()
                    .await
                    .expect("server should accept stream")
                    .expect("accepted stream should be valid");
                let _send = respond
                    .send_response(http::Response::new(()), false)
                    .expect("server should send response headers");
                while conn.accept().await.is_some() {}
            });
            let (mut sender, driver) = h2::client::Builder::new()
                .handshake::<_, bytes::Bytes>(client)
                .await
                .expect("client h2 handshake should succeed");
            let driver_task = tokio::spawn(async move {
                let _ = driver.await;
            });
            let request = http::Request::builder()
                .method("GET")
                .uri("https://xhttp.test/down")
                .body(())
                .expect("request should build");
            let (response, send) = sender
                .send_request(request, true)
                .expect("client should send request");
            let mut reader = ResponseReader::with_path(response, Some(lease));
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let reading = tokio::spawn(async move {
                let mut byte = [0u8; 1];
                let mut ready = Some(ready_tx);
                let result = std::future::poll_fn(|cx| {
                    let mut buf = tokio::io::ReadBuf::new(&mut byte);
                    match std::pin::Pin::new(&mut reader).poll_read(cx, &mut buf) {
                        std::task::Poll::Pending => {
                            if let Some(tx) = ready.take() {
                                let _ = tx.send(());
                            }
                            std::task::Poll::Pending
                        }
                        std::task::Poll::Ready(res) => std::task::Poll::Ready(res),
                    }
                })
                .await;
                (reader, result)
            });
            ready_rx
                .await
                .expect("xhttp H2 reader must park before lease stop");
            authority.stop();
            driver_task.abort();
            let _ = driver_task.await;
            let (reader, result) = reading.await.expect("reader task should finish cleanly");
            let error = result.expect_err("stopped path lease must abort xhttp H2 read");
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
            let failure = crate::vless_raw_state::VlessRawFailure::io(
                crate::vless_raw_state::VlessRawPhase::Read,
                &error,
            );
            assert_eq!(
                failure.kind,
                crate::vless_raw_state::VlessRawFailureKind::Cancelled
            );
            drop((reader, sender, send));
            let _ = peer.await;
        })
        .await
        .expect("xhttp H2 path-lease test should complete within bound");
    }
}
