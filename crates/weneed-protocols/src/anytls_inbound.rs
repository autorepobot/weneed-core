// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON `AnyTLS` inbound runtime.
//!
//! Supports `none`, `tls` (including mTLS and `rejectUnknownSni`), and `reality`
//! security across TCP listeners, `sniRouter` handoffs, and `#[cfg(unix)]`
//! Unix domain listeners, with 8-byte prefix fast-path mismatch fallback,
//! constant-time 32-byte digest verification, lossless HTTP/1.x path sniffing,
//! optional `HAProxy` PROXY v1/v2 headers, `pushPaddingScheme`, `sing-UoTv1/v2`,
//! stream-limit `Fin` isolation, and immediate kick/expiry teardown.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::task::JoinSet;
use weneed_anytls_session::{
    ClientHelloSettings, Command, FRAME_HEADER_LEN, FrameHeader, MAX_DATA_LEN, PaddingScheme,
    ServerSettings, TargetAddress, encode_frame, encode_frames_with_max_payload,
};
use weneed_config_adapter::{
    InboundHandlerPlan, NativeAnyTlsInboundPlan, StreamNetwork, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use crate::anytls_accounts::{AnyTlsAuthOutcome, AnyTlsAuthenticatedUser, AnyTlsInboundRuntime};
#[cfg(feature = "udp-relay")]
use crate::anytls_uot::{TokioUotIo, UotLengthReader, UotMultiReader, decode_socks5_addr_async, encode_addr_parser_dest};
use weneed_platform_net::connection_budget::{StreamBudget, StreamPermit};
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use weneed_platform_net::ntp_clock::NtpClock;
use crate::hooks::NullMuxObserver;
use weneed_platform_net::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
use weneed_tls_certs::raw_tls_config::prepared_server_with_admission;
use crate::inbound_reality::InboundRealitySlot;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_with_prefix,
};
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::inbound::{HandshakeDropGuard, InboundSecurity, InboundServices, InboundStream, PendingStream};
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshakeIoError, SocksReplyVersion,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::socks_session::SocksSessionError;
use crate::stats_hooks::NewConnectionMetadata;
use crate::{PlatformNetworkPurpose, TcpDispatchError};

#[cfg(feature = "udp-relay")]
const MAX_ANYTLS_UDP_FRAME: usize = u16::MAX as usize;

const MAX_PADDING0_BYTES: usize = u16::MAX as usize;
const MAX_REJECTED_STREAM_IDS: usize = 4096;
const SESSION_WRITER_CHANNEL_CAP: usize = 256;
const STREAM_RX_CHANNEL_CAP: usize = 512;

#[derive(Default)]
struct RejectedStreamIds {
    order: VecDeque<u32>,
    set: HashSet<u32>,
}

impl RejectedStreamIds {
    fn contains(&self, sid: u32) -> bool {
        self.set.contains(&sid)
    }

    fn insert(&mut self, sid: u32) {
        if self.set.insert(sid) {
            self.order.push_back(sid);
            if self.order.len() > MAX_REJECTED_STREAM_IDS
                && let Some(evicted) = self.order.pop_front()
            {
                self.set.remove(&evicted);
            }
        }
    }

    fn remove(&mut self, sid: u32) {
        if self.set.remove(&sid) {
            self.order.retain(|ordered| *ordered != sid);
        }
    }
}

#[cfg(test)]
mod rejected_stream_ids_tests {
    use super::*;

    #[test]
    fn finished_stream_id_does_not_alias_later_rejection_fifo() {
        let mut rejected = RejectedStreamIds::default();
        rejected.insert(7);
        rejected.remove(7);
        rejected.insert(7);
        assert!(rejected.contains(7));
        assert_eq!(rejected.order.len(), 1, "finished ID left an alias in rejection FIFO");
    }
}

/// Prepared immutable configuration and live account handle for one `AnyTLS` inbound.
#[derive(Clone)]
pub struct PreparedAnyTlsInbound {
    pub tag: Box<str>,
    pub plan: NativeAnyTlsInboundPlan,
    pub runtime: AnyTlsInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub server_padding: Arc<PaddingScheme>,
    pub security: InboundSecurity,
}

impl PreparedAnyTlsInbound {
    /// Prepares an immutable `AnyTLS` inbound runtime from a validated inbound plan.
    ///
    /// # Errors
    /// Returns a static error description if the plan, padding scheme, or security configuration is invalid.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let plan = handler
            .anytls()
            .ok_or("expected validated AnyTLS inbound plan")?
            .clone();
        let server_padding = if plan.padding_scheme().is_empty() {
            PaddingScheme::default_scheme()
        } else {
            PaddingScheme::parse_strict_lines(plan.padding_scheme())
        }
        .map_err(|_| "invalid AnyTLS inbound paddingScheme")?;

        let security = match handler.stream() {
            None => InboundSecurity::None,
            Some(stream) => {
                if stream.network() != StreamNetwork::Tcp
                    || stream.address().is_some()
                    || stream.port().is_some()
                {
                    return Err("AnyTLS inbound stream transport must be tcp");
                }
                match stream.security() {
                    StreamSecurityPlan::None => InboundSecurity::None,
                    StreamSecurityPlan::Tls(tls_plan) => {
                        let raw_tls = tls_plan
                            .raw_server()
                            .ok_or("AnyTLS TLS inbound requires server TLS material")?;
                        let prepared = prepared_server_with_admission(raw_tls)
                            .map_err(|_| "AnyTLS TLS server configuration failed")?;
                        InboundSecurity::Tls {
                            tls: prepared,
                            reject_unknown_sni: raw_tls.reject_unknown_sni(),
                        }
                    }
                    StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(
                        real_plan,
                    )) => {
                        let has_alpn_fallback =
                            plan.fallbacks().iter().any(|fb| !fb.alpn.is_empty());
                        InboundSecurity::Reality(Arc::new(InboundRealitySlot::prepare(
                            real_plan,
                            has_alpn_fallback,
                        )?))
                    }
                    StreamSecurityPlan::Reality(_) => {
                        return Err("AnyTLS inbound REALITY requires server security parameters");
                    }
                }
            }
        };

        let runtime =
            AnyTlsInboundRuntime::from_plan(&plan).with_clock(Arc::clone(ntp_clock));
        let tag: Box<str> = handler.tag().into();
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::AnyTls));
        Ok(Self {
            tag,
            plan,
            runtime,
            identity,
            server_padding: Arc::new(server_padding),
            security,
        })
    }
}

fn handshake_read_err(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

fn handshake_eof_err() -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into()
}

fn observe_cancel<O: AsyncSocksSessionObserver + ?Sized>(
    report: &mut AsyncRawSocksSessionReport,
    observer: &O,
    admitted_at: Instant,
) -> AsyncRawSocksSessionTermination {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    crate::native_socks_transport::NativeFrontendReport::observe(
        report,
        AsyncSocksSessionEvent::CancellationObserved,
        at,
        admitted_at,
    );
    AsyncRawSocksSessionTermination::Cancelled
}

/// Serves one accepted TCP socket (directly or via `sniRouter` with prefixed `ClientHello`) on an `AnyTLS` inbound.
///
/// # Errors
/// Returns [`AsyncSocksSessionError`] if establishment deadline overflows, handshake/TLS fails, or authentication is rejected.
#[allow(
    clippy::too_many_lines,
    reason = "The three security branches retain one admission through carrier handoff"
)]
pub(crate) async fn serve_anytls_direct_listener(
    request: PendingStream<'_>,
    prepared: &PreparedAnyTlsInbound,
    services: &InboundServices,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let PendingStream {
        stream: InboundStream {
            socket,
            endpoint,
            admitted_at,
            policy,
            cancellation,
            observer,
            streams,
            outer_permit: _outer_permit,
        },
        prefix: wire_buf,
        guard: handshake_guard,
    } = request;
    let dispatcher = services.tcp_dispatcher.as_ref();
    let verified_client = endpoint.verified_client();
    let verified_ip = endpoint.verified_client_ip();
    let route_local = endpoint.route_local();
    let socket_local = endpoint.socket_local();
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(Some(&prepared.tag))
        .unwrap_or_else(|| policy.handshake().timeout());
    let Some(deadline) = admitted_at.checked_add(policy.establishment_timeout().max(hs_timeout))
    else {
        drop(handshake_guard);
        return Err(SocksSessionError::EstablishmentDeadlineOverflow.into());
    };

    match &prepared.security {
        InboundSecurity::None => {
            let io = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            serve_anytls_plaintext_io(
                io,
                String::new(),
                String::new(),
                endpoint,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                cancellation,
                observer,
                streams,
                report,
                handshake_guard,
            )
            .await
        }
        InboundSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let prefixed = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            let tls_endpoint = tls.endpoint();
            let hs = match Box::pin(select_establishment(
                accept_server_tls_async(
                    prefixed,
                    &tls_endpoint,
                    verified_ip,
                    Some(socket_local.ip()),
                    Some(socket_local),
                ),
                Some(deadline),
                cancellation,
            ))
            .await
            {
                Ok(outcome) => outcome,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let tls_stream = match hs {
                AcceptServerTlsOutcome::Established(stream) => stream,
                AcceptServerTlsOutcome::AcmeChallengeServed => {
                    drop(handshake_guard);
                    return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
                }
            };
            let Ok(mtls_admission) = tls.client_admission(tls_stream.peer_certificates()) else {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
            };
            if *reject_unknown_sni
                && !crate::tls_bridge::sni_or_local_ip_matches_cert(
                    tls,
                    tls_stream.requested_server_name(),
                    Some(socket_local.ip()),
                )
            {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
            }
            let (mtls_cancel, _mtls_guard) =
                weneed_tls_certs::tls_client_auth::bind_mtls_cancellation(cancellation, &mtls_admission);
            let conn_sni = tls_stream
                .requested_server_name()
                .unwrap_or_default()
                .to_owned();
            let conn_alpn = tls_stream
                .negotiated_server_alpn()
                .map_or_default(|raw| String::from_utf8_lossy(raw).into_owned());
            serve_anytls_plaintext_io(
                tls_stream,
                conn_sni,
                conn_alpn,
                endpoint,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                &mtls_cancel,
                observer,
                streams,
                report,
                handshake_guard,
            )
            .await
        }
        InboundSecurity::Reality(slot) => {
            let Some(live) = slot.get() else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            let tcp = match socket.into_tcp_or_loopback_bridge().await {
                Ok(tcp) => tcp,
                Err(err) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let hs_ctx = RealityAsyncHandshakeContext::new(
                Arc::clone(&live.runtime),
                Arc::clone(&live.network),
                live.cpu.clone(),
                cancellation.clone(),
                live.raw_observer.clone(),
                live.reality_observer.buffers(),
            )
            .with_target_endpoint(live.target_endpoint.clone())
            .with_proxy_endpoints(Some((verified_client, route_local)));
            let outcome = match handshake_with_prefix(tcp, &wire_buf, admitted_at, hs_ctx).await
            {
                Ok(outcome) => outcome,
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
                    if cancellation.is_cancelled() =>
                {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(_) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    Box::pin(run_observed_fallback_relay(
                        handoff,
                        &live.reality_observer,
                        || drop(handshake_guard),
                    ))
                    .await;
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                }
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (tls_stream, _, _, _) = handoff.into_parts();
                    let conn_sni = tls_stream
                        .requested_server_name()
                        .unwrap_or_default()
                        .to_owned();
                    let conn_alpn = tls_stream
                        .negotiated_server_alpn()
                        .map_or_default(|raw| String::from_utf8_lossy(raw).into_owned());
                    serve_anytls_plaintext_io(
                        tls_stream,
                        conn_sni,
                        conn_alpn,
                        endpoint,
                        deadline,
                        prepared,
                        services,
                        dispatcher,
                        admitted_at,
                        cancellation,
                        observer,
                        streams,
                        report,
                        handshake_guard,
                    )
                    .await
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Plaintext AnyTLS handshake performs 8-byte prefix probe, 32-byte digest auth, fallback handoff, and padding0 drain in one linear flow"
)]
async fn serve_anytls_plaintext_io<IO, D, O>(
    mut io: IO,
    conn_sni: String,
    conn_alpn: String,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    deadline: Instant,
    prepared: &PreparedAnyTlsInbound,
    services: &InboundServices,
    dispatcher: &D,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let verified_peer = endpoint.verified_client();
    let local_addr = endpoint.route_local();
    let mut replay_buf = Vec::with_capacity(64);
    let mut scratch = [0u8; 64];

    // Step 1: 8-byte prefix fast-path authentication read.
    while replay_buf.len() < 8 {
        let need = (8 - replay_buf.len()).min(scratch.len());
        let Some(dst) = scratch.get_mut(..need) else {
            drop(handshake_guard);
            return Err(handshake_eof_err());
        };
        let n = match select_establishment(io.read(dst), Some(deadline), cancellation).await {
            Ok(n) => n,
            Err(err) => {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(err.kind()));
            }
        };
        if n == 0 {
            if replay_buf.is_empty() || prepared.plan.fallbacks().is_empty() {
                drop(handshake_guard);
                return Err(handshake_eof_err());
            }
            return crate::inbound_fallback::handle_inbound_fallback(
                io,
                replay_buf,
                prepared.plan.fallbacks(),
                PlatformNetworkPurpose::AnyTlsTcp,
                &prepared.tag,
                conn_sni,
                conn_alpn,
                verified_peer,
                deadline,
                services,
                cancellation,
                handshake_guard,
            )
            .await;
        }
        if let Some(chunk) = scratch.get(..n) {
            replay_buf.extend_from_slice(chunk);
        }
    }

    let Some(&prefix8) = replay_buf.first_chunk::<8>() else {
        drop(handshake_guard);
        return Err(handshake_eof_err());
    };
    if !prepared.runtime.check_prefix8(&prefix8) {
        return crate::inbound_fallback::handle_inbound_fallback(
            io,
            replay_buf,
            prepared.plan.fallbacks(),
            PlatformNetworkPurpose::AnyTlsTcp,
            &prepared.tag,
            conn_sni,
            conn_alpn,
            verified_peer,
            deadline,
            services,
            cancellation,
            handshake_guard,
        )
        .await;
    }

    // Step 2: 32-byte full SHA256(password) digest read + constant-time verification.
    while replay_buf.len() < 32 {
        let need = (32 - replay_buf.len()).min(scratch.len());
        let Some(dst) = scratch.get_mut(..need) else {
            drop(handshake_guard);
            return Err(handshake_eof_err());
        };
        let n = match select_establishment(io.read(dst), Some(deadline), cancellation).await {
            Ok(n) => n,
            Err(err) => {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(err.kind()));
            }
        };
        if n == 0 {
            if prepared.plan.fallbacks().is_empty() {
                drop(handshake_guard);
                return Err(handshake_eof_err());
            }
            return crate::inbound_fallback::handle_inbound_fallback(
                io,
                replay_buf,
                prepared.plan.fallbacks(),
                PlatformNetworkPurpose::AnyTlsTcp,
                &prepared.tag,
                conn_sni,
                conn_alpn,
                verified_peer,
                deadline,
                services,
                cancellation,
                handshake_guard,
            )
            .await;
        }
        if let Some(chunk) = scratch.get(..n) {
            replay_buf.extend_from_slice(chunk);
        }
    }

    let Some((&digest, tail)) = replay_buf.split_first_chunk::<32>() else {
        drop(handshake_guard);
        return Err(handshake_eof_err());
    };
    let auth_user = match prepared.runtime.authenticate(&digest) {
        AnyTlsAuthOutcome::Authenticated(user) => user,
        AnyTlsAuthOutcome::RejectedAccount => {
            // Known disabled/expired credential must fail closed without falling back.
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        }
        AnyTlsAuthOutcome::Prefix8Mismatch | AnyTlsAuthOutcome::Digest32Mismatch => {
            return crate::inbound_fallback::handle_inbound_fallback(
                io,
                replay_buf,
                prepared.plan.fallbacks(),
                PlatformNetworkPurpose::AnyTlsTcp,
                &prepared.tag,
                conn_sni,
                conn_alpn,
                verified_peer,
                deadline,
                services,
                cancellation,
                handshake_guard,
            )
            .await;
        }
    };

    let mut prefixed = PrefixedIo {
        io,
        prefix: Bytes::copy_from_slice(tail),
    };

    // Step 3: Discard initial padding0 (`u16 BE len` + `len` bytes).
    let padding0_len = match select_establishment(prefixed.read_u16(), Some(deadline), cancellation).await {
        Ok(len) => usize::from(len),
        Err(err) => {
            drop(handshake_guard);
            if cancellation.is_cancelled() {
                return Ok(observe_cancel(report, observer, admitted_at));
            }
            return Err(handshake_read_err(err.kind()));
        }
    };
    if padding0_len > MAX_PADDING0_BYTES {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    }
    if let Err(err) = select_establishment(
        discard_exact_bytes(&mut prefixed, padding0_len),
        Some(deadline),
        cancellation,
    )
    .await
    {
        drop(handshake_guard);
        if cancellation.is_cancelled() {
            return Ok(observe_cancel(report, observer, admitted_at));
        }
        return Err(handshake_read_err(err.kind()));
    }

    drop(handshake_guard);
    run_anytls_session(
        prefixed,
        auth_user,
        verified_peer,
        local_addr,
        endpoint,
        prepared,
        services,
        dispatcher,
        cancellation,
        streams,
    )
    .await
}

async fn discard_exact_bytes<R: AsyncRead + Unpin>(reader: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut discard = [0u8; 4096];
    while remaining > 0 {
        let step = remaining.min(discard.len());
        if let Some(chunk) = discard.get_mut(..step) {
            reader.read_exact(chunk).await?;
        }
        remaining -= step;
    }
    Ok(())
}

enum ServerWireMsg {
    Data {
        sid: u32,
        data: Vec<u8>,
    },
    Control {
        cmd: Command,
        sid: u32,
        data: Vec<u8>,
    },
}

struct AnyTlsServerReader {
    rx: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
}

impl AnyTlsServerReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>, initial: Vec<u8>) -> Self {
        Self {
            rx,
            pending: initial,
            offset: 0,
            eof: false,
        }
    }
}

impl AsyncRead for AnyTlsServerReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(avail) = self.pending.get(self.offset..)
                && !avail.is_empty()
            {
                let count = avail.len().min(buf.remaining());
                if let Some(slice) = avail.get(..count) {
                    buf.put_slice(slice);
                }
                self.offset += count;
                if self.offset == self.pending.len() {
                    self.pending.clear();
                    self.offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.rx).poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.pending = chunk;
                    self.offset = 0;
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

type ReserveFuture = Pin<
    Box<dyn Future<Output = Result<OwnedPermit<ServerWireMsg>, mpsc::error::SendError<()>>> + Send>,
>;

struct AnyTlsServerWriter {
    sid: u32,
    tx: mpsc::Sender<ServerWireMsg>,
    fin_sent: Arc<AtomicBool>,
    psh_max_payload: Option<usize>,
    pending_reserve: Option<ReserveFuture>,
    shutdown_reserve: Option<ReserveFuture>,
    shutdown_done: bool,
}

impl AnyTlsServerWriter {
    fn new(
        sid: u32,
        tx: mpsc::Sender<ServerWireMsg>,
        fin_sent: Arc<AtomicBool>,
        psh_max_payload: Option<usize>,
    ) -> Self {
        Self {
            sid,
            tx,
            fin_sent,
            psh_max_payload,
            pending_reserve: None,
            shutdown_reserve: None,
            shutdown_done: false,
        }
    }

    const fn preferred_write_chunk(&self) -> Option<usize> {
        self.psh_max_payload
    }

    fn send_fin_if_needed(&mut self) -> impl Future<Output = ()> + Send + 'static {
        // A cancelled PSH must not retain the last slot ahead of FIN.
        self.pending_reserve = None;
        self.shutdown_reserve = None;
        let finished = Arc::clone(&self.fin_sent);
        let tx = self.tx.clone();
        let sid = self.sid;
        async move {
            if !finished.load(Ordering::Acquire)
                && let Ok(slot) = tx.reserve().await
                && !finished.swap(true, Ordering::AcqRel)
            {
                slot.send(ServerWireMsg::Control {
                    cmd: Command::Fin,
                    sid,
                    data: Vec::new(),
                });
            }
        }
    }
}

impl Drop for AnyTlsServerWriter {
    fn drop(&mut self) {
        self.pending_reserve = None;
        self.shutdown_reserve = None;
        if !self.fin_sent.swap(true, Ordering::AcqRel) {
            let _ = self.tx.try_send(ServerWireMsg::Control {
                cmd: Command::Fin,
                sid: self.sid,
                data: Vec::new(),
            });
        }
    }
}

impl AsyncWrite for AnyTlsServerWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fin_sent.load(Ordering::Acquire) || self.shutdown_reserve.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS server stream already finished",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let tx = &this.tx;
        let reserve = this.pending_reserve.get_or_insert_with(|| {
            let tx = tx.clone();
            Box::pin(async move { tx.reserve_owned().await })
        });
        let permit = match reserve.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                this.pending_reserve = None;
                permit
            }
            Poll::Ready(Err(_)) => {
                this.pending_reserve = None;
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
        };
        let max_payload = this.psh_max_payload.unwrap_or(MAX_DATA_LEN);
        let chunk_len = buf.len().min(max_payload);
        let data = buf.get(..chunk_len).unwrap_or(buf).to_vec();
        permit.send(ServerWireMsg::Data {
            sid: this.sid,
            data,
        });
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_reserve = None;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_reserve = None;
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if self.fin_sent.load(Ordering::Acquire) && self.shutdown_reserve.is_none() {
            self.shutdown_done = true;
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let tx = &this.tx;
        let reserve = this.shutdown_reserve.get_or_insert_with(|| {
            let tx = tx.clone();
            Box::pin(async move { tx.reserve_owned().await })
        });
        match reserve.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                this.shutdown_reserve = None;
                if !this.fin_sent.swap(true, Ordering::AcqRel) {
                    permit.send(ServerWireMsg::Control {
                        cmd: Command::Fin,
                        sid: this.sid,
                        data: Vec::new(),
                    });
                }
                this.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.shutdown_reserve = None;
                this.fin_sent.store(true, Ordering::Release);
                this.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

struct ActiveConnStreamGuard {
    sid: u32,
    active_counter: Arc<AtomicUsize>,
    done_tx: mpsc::UnboundedSender<u32>,
    _global_permit: Option<StreamPermit>,
}

impl Drop for ActiveConnStreamGuard {
    fn drop(&mut self) {
        self.active_counter.fetch_sub(1, Ordering::AcqRel);
        let _ = self.done_tx.send(self.sid);
    }
}

async fn run_anytls_writer<W: AsyncWrite + Unpin>(
    mut wire_wr: W,
    mut rx: mpsc::Receiver<ServerWireMsg>,
    cancel: CancellationToken,
    psh_max_payload: Option<usize>,
) {
    let max_payload = psh_max_payload.unwrap_or(MAX_DATA_LEN);
    loop {
        let msg = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            next = rx.recv() => match next {
                Some(m) => m,
                None => break,
            }
        };
        let mut pending_batch = Vec::with_capacity(4);
        pending_batch.push(msg);
        while pending_batch.len() < 16 {
            match rx.try_recv() {
                Ok(next) => pending_batch.push(next),
                Err(_) => break,
            }
        }
        for item in pending_batch {
            match item {
                ServerWireMsg::Data { sid, data } => {
                    for encoded in
                        encode_frames_with_max_payload(Command::Psh, sid, &data, max_payload)
                    {
                        if wire_wr.write_all(&encoded).await.is_err() {
                            cancel.cancel();
                            return;
                        }
                    }
                }
                ServerWireMsg::Control { cmd, sid, data } => {
                    let Ok(encoded) = encode_frame(cmd, sid, &data) else {
                        cancel.cancel();
                        return;
                    };
                    if wire_wr.write_all(&encoded).await.is_err() {
                        cancel.cancel();
                        return;
                    }
                }
            }
        }
        if wire_wr.flush().await.is_err() {
            cancel.cancel();
            return;
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Main AnyTLS session multiplex loop coordinates cancellation, settings/padding updates, stream budgets, and substream dispatch"
)]
async fn run_anytls_session<IO, D>(
    io: IO,
    auth_user: AnyTlsAuthenticatedUser,
    verified_peer: Option<SocketAddr>,
    local_addr: SocketAddr,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    prepared: &PreparedAnyTlsInbound,
    services: &InboundServices,
    dispatcher: &D,
    cancellation: &CancellationToken,
    streams: &StreamBudget,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
{
    let Ok(admitted_policy) = dispatcher.admit_mux_carrier_policy(
        Some(&prepared.tag),
        Some((&auth_user.account_id, &auth_user.control)),
        verified_peer.map(|p| p.ip()),
    ) else {
        return Ok(AsyncRawSocksSessionTermination::Blocked);
    };

    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "anytls",
            source: verified_peer,
            target: "anytls-session".into(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    let session_cancel = CancellationToken::new();
    let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
    let psh_max_payload = io
        .effective_max_plaintext()
        .map(|limit| limit.saturating_sub(FRAME_HEADER_LEN).clamp(1, MAX_DATA_LEN));
    let (wire_rd_raw, wire_wr) = tokio::io::split(io);
    let mut wire_rd = tokio::io::BufReader::with_capacity(16 * 1024, wire_rd_raw);

    let (frame_tx, frame_rx) = mpsc::channel::<ServerWireMsg>(SESSION_WRITER_CHANNEL_CAP);
    let writer_cancel = session_cancel.clone();
    let writer_handle = tokio::spawn(run_anytls_writer(
        wire_wr,
        frame_rx,
        writer_cancel,
        psh_max_payload,
    ));

    let active_streams_counter = Arc::new(AtomicUsize::new(0));
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u32>();
    let mut stream_senders: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut rejected = RejectedStreamIds::default();
    let mut substream_tasks: JoinSet<()> = JoinSet::new();

    let mut received_settings = false;
    let mut peer_version: u8 = 1;
    let shared_policy = admitted_policy.map(Arc::new);

    let ctx = Arc::new(AnyTlsSessionContext {
        inbound_tag: prepared.tag.clone(),
        identity: Arc::clone(&prepared.identity),
        #[cfg(feature = "udp-relay")]
        udp_relay: prepared.plan.udp_relay(),
        #[cfg(feature = "udp-relay")]
        udp_nat: prepared.plan.udp_nat(),
        verified_peer,
        local_addr,
        endpoint,
        auth_user: auth_user.clone(),
        admitted_policy: shared_policy,
        services_registry: Arc::clone(&services.registry),
        #[cfg(feature = "udp-relay")]
        udp_dispatcher: services.udp_dispatcher.clone(),
        stats: Arc::clone(&services.stats),
        outbound_tags: Arc::clone(&services.outbound_tags),
        establishment_timeout: services.establishment_timeout,
        #[cfg(feature = "udp-relay")]
        resource_budgets: Arc::clone(&services.resource_budgets),
        frame_tx: frame_tx.clone(),
        psh_max_payload,
    });

    let mut termination = AsyncRawSocksSessionTermination::DirectionsClosed;
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];

    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                termination = AsyncRawSocksSessionTermination::Cancelled;
                break;
            }
            () = auth_user.account_cancel.cancelled() => {
                termination = AsyncRawSocksSessionTermination::Cancelled;
                break;
            }
            () = stats_kick.cancelled() => {
                termination = AsyncRawSocksSessionTermination::Cancelled;
                break;
            }
            () = async {
                match &policy_watch {
                    Some(watch) => watch.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => {
                termination = AsyncRawSocksSessionTermination::Cancelled;
                break;
            }
            done_sid = done_rx.recv() => {
                if let Some(sid) = done_sid {
                    stream_senders.remove(&sid);
                }
                while let Some(_joined) = substream_tasks.try_join_next() {}
            }
            read_res = read_next_frame(&mut wire_rd, &mut hdr_buf) => {
                let (header, data) = match read_res {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    Err(_) => {
                        let _ = frame_tx.try_send(ServerWireMsg::Control {
                            cmd: Command::Alert,
                            sid: 0,
                            data: b"invalid frame".to_vec(),
                        });
                        break;
                    }
                };
                match header.command {
                    Command::Waste
                    | Command::ServerSettings
                    | Command::UpdatePaddingScheme
                    | Command::SynAck
                    | Command::HeartResponse => {}
                    Command::HeartRequest => {
                        if frame_tx.send(ServerWireMsg::Control {
                            cmd: Command::HeartResponse,
                            sid: header.stream_id,
                            data: Vec::new(),
                        }).await.is_err() {
                            break;
                        }
                    }
                    Command::Alert => break,
                    Command::Settings => {
                        let Ok(settings) = ClientHelloSettings::decode_permissive(&data) else {
                            let _ = frame_tx.send(ServerWireMsg::Control {
                                cmd: Command::Alert,
                                sid: 0,
                                data: b"invalid settings frame".to_vec(),
                            }).await;
                            break;
                        };
                        received_settings = true;
                        peer_version = settings.version;
                        if peer_version >= 2
                            && frame_tx.send(ServerWireMsg::Control {
                                cmd: Command::ServerSettings,
                                sid: 0,
                                data: ServerSettings { version: 2 }.encode(),
                            }).await.is_err()
                        {
                            break;
                        }
                        if prepared.plan.push_padding_scheme() {
                            let matches_server = settings.padding_md5.as_deref().is_some_and(|m| {
                                m.eq_ignore_ascii_case(prepared.server_padding.md5_hex())
                            });
                            if !matches_server
                                && frame_tx.send(ServerWireMsg::Control {
                                    cmd: Command::UpdatePaddingScheme,
                                    sid: 0,
                                    data: prepared.server_padding.raw_scheme().to_vec(),
                                }).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                    Command::Fin => {
                        stream_senders.remove(&header.stream_id);
                        rejected.remove(header.stream_id);
                    }
                    Command::Psh => {
                        let sid = header.stream_id;
                        if rejected.contains(sid) {
                            continue;
                        }
                        if let Some(tx) = stream_senders.get(&sid).cloned() {
                            let send_res = tokio::select! {
                                biased;
                                () = cancellation.cancelled() => Err(()),
                                () = auth_user.account_cancel.cancelled() => Err(()),
                                () = stats_kick.cancelled() => Err(()),
                                res = tx.send(data) => res.map_err(|_| ()),
                            };
                            if send_res.is_err() && !cancellation.is_cancelled() {
                                stream_senders.remove(&sid);
                            }
                        }
                    }
                    Command::Syn => {
                        if !received_settings {
                            let _ = frame_tx.send(ServerWireMsg::Control {
                                cmd: Command::Alert,
                                sid: 0,
                                data: b"client did not send its settings".to_vec(),
                            }).await;
                            break;
                        }
                        let sid = header.stream_id;
                        if stream_senders.contains_key(&sid) || rejected.contains(sid) {
                            continue;
                        }
                        let per_conn_limit = services.max_streams_per_connection as usize;
                        let current_active = active_streams_counter.load(Ordering::Acquire);
                        let global_permit = if per_conn_limit > 0 && current_active >= per_conn_limit {
                            None
                        } else {
                            streams.reserve().ok()
                        };
                        let Some(global_permit) = global_permit else {
                            rejected.insert(sid);
                            if peer_version >= 2 {
                                let _ = frame_tx.send(ServerWireMsg::Control {
                                    cmd: Command::SynAck,
                                    sid,
                                    data: b"stream limit exceeded".to_vec(),
                                }).await;
                            }
                            let _ = frame_tx.send(ServerWireMsg::Control {
                                cmd: Command::Fin,
                                sid,
                                data: Vec::new(),
                            }).await;
                            continue;
                        };

                        let (stx, srx) = mpsc::channel::<Vec<u8>>(STREAM_RX_CHANNEL_CAP);
                        stream_senders.insert(sid, stx);
                        active_streams_counter.fetch_add(1, Ordering::AcqRel);
                        let guard = ActiveConnStreamGuard {
                            sid,
                            active_counter: Arc::clone(&active_streams_counter),
                            done_tx: done_tx.clone(),
                            _global_permit: global_permit,
                        };
                        let sub_ctx = Arc::clone(&ctx);
                        let tcp_dispatcher = Arc::clone(&services.tcp_dispatcher);
                        let sub_cancel = session_cancel.clone();
                        substream_tasks.spawn(async move {
                            let _guard = guard;
                            Box::pin(handle_anytls_substream(
                                sid,
                                peer_version,
                                data,
                                srx,
                                sub_ctx,
                                tcp_dispatcher,
                                sub_cancel,
                            ))
                            .await;
                        });
                    }
                }
            }
        }
    }

    session_cancel.cancel();
    stream_senders.clear();
    substream_tasks.abort_all();
    while substream_tasks.join_next().await.is_some() {}
    drop(frame_tx);
    let _ = tokio::time::timeout(Duration::from_millis(250), writer_handle).await;
    let _ = dispatcher;
    Ok(termination)
}

async fn read_next_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    hdr_buf: &mut [u8; FRAME_HEADER_LEN],
) -> io::Result<Option<(FrameHeader, Vec<u8>)>> {
    match reader.read_exact(hdr_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let header = FrameHeader::decode(hdr_buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let mut data = vec![0u8; usize::from(header.data_len)];
    if !data.is_empty() {
        reader.read_exact(&mut data).await?;
    }
    Ok(Some((header, data)))
}

struct AnyTlsSessionContext {
    inbound_tag: Box<str>,
    identity: Arc<InboundIdentity>,
    #[cfg(feature = "udp-relay")]
    udp_relay: bool,
    #[cfg(feature = "udp-relay")]
    udp_nat: weneed_config_adapter::NativeTunUdpNatPlan,
    verified_peer: Option<SocketAddr>,
    local_addr: SocketAddr,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    auth_user: AnyTlsAuthenticatedUser,
    admitted_policy: Option<Arc<AdmittedPolicySession>>,
    services_registry: Arc<crate::vless_raw_state::RawRegistry>,
    #[cfg(feature = "udp-relay")]
    udp_dispatcher: Option<Arc<dyn crate::udp_hooks::UdpDispatcher>>,
    stats: crate::stats_hooks::DynStatsCollector,
    outbound_tags: Arc<[Box<str>]>,
    establishment_timeout: Duration,
    #[cfg(feature = "udp-relay")]
    resource_budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    frame_tx: mpsc::Sender<ServerWireMsg>,
    psh_max_payload: Option<usize>,
}

impl AnyTlsSessionContext {
    async fn send_synack(&self, sid: u32, peer_version: u8, err: Option<&str>) -> bool {
        if peer_version < 2 {
            return true;
        }
        let data = err.map_or_else(Vec::new, |msg| msg.as_bytes().to_vec());
        self.frame_tx
            .send(ServerWireMsg::Control {
                cmd: Command::SynAck,
                sid,
                data,
            })
            .await
            .is_ok()
    }
}

async fn read_target_address_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<TargetAddress> {
    let atyp = reader.read_u8().await?;
    match atyp {
        1 => {
            let mut address = [0u8; 4];
            reader.read_exact(&mut address).await?;
            let port = reader.read_u16().await?;
            Ok(TargetAddress::Ipv4 { address, port })
        }
        4 => {
            let mut address = [0u8; 16];
            reader.read_exact(&mut address).await?;
            let port = reader.read_u16().await?;
            Ok(TargetAddress::Ipv6 { address, port })
        }
        3 => {
            let len = usize::from(reader.read_u8().await?);
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty AnyTLS target domain",
                ));
            }
            let mut raw = vec![0u8; len];
            reader.read_exact(&mut raw).await?;
            let name = String::from_utf8(raw).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS target domain UTF-8")
            })?;
            let port = reader.read_u16().await?;
            Ok(TargetAddress::Domain { name, port })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid AnyTLS target address type",
        )),
    }
}

struct AnyTlsSniffSource<'a> {
    reader: &'a mut AnyTlsServerReader,
    ctx: &'a AnyTlsSessionContext,
    sid: u32,
    peer_version: u8,
    synack_sent: &'a mut bool,
    prefix: Vec<u8>,
    last_sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
}

impl crate::native_socks_transport::TcpSniffSource for AnyTlsSniffSource<'_> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>,
    > {
        Box::pin(async move {
            if !*self.synack_sent {
                if !self.ctx.send_synack(self.sid, self.peer_version, None).await {
                    return Err(TcpDispatchError::Cancelled);
                }
                *self.synack_sent = true;
            }
            let res = crate::native_socks_transport::sniff_buffered_reader(
                self.reader,
                &mut self.prefix,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await?;
            if let Some(ref matched) = res {
                self.last_sniff_protocol = Some(matched.protocol);
            }
            Ok(res)
        })
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Substream handler sequences target read, UoT handoff, static route precheck, sniffing, and relay teardown"
)]
async fn handle_anytls_substream(
    sid: u32,
    peer_version: u8,
    syn_data: Vec<u8>,
    rx: mpsc::Receiver<Vec<u8>>,
    ctx: Arc<AnyTlsSessionContext>,
    dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    cancel: CancellationToken,
) {
    let fin_sent = Arc::new(AtomicBool::new(false));
    let mut reader = AnyTlsServerReader::new(rx, syn_data);
    let mut writer = AnyTlsServerWriter::new(
        sid,
        ctx.frame_tx.clone(),
        Arc::clone(&fin_sent),
        ctx.psh_max_payload,
    );

    let setup_deadline = Instant::now() + ctx.establishment_timeout;
    let Ok(target) = select_establishment(
        read_target_address_async(&mut reader),
        Some(setup_deadline),
        &cancel,
    )
    .await
    else {
        writer.send_fin_if_needed().await;
        return;
    };

    let sub_policy = match ctx.admitted_policy.as_deref() {
        Some(parent_policy) => {
            if let Ok(sub_policy) = parent_policy.try_admit_substream(cancel.clone()) {
                Some(sub_policy)
            } else {
                let _ = ctx
                    .send_synack(sid, peer_version, Some("connection policy limit exceeded"))
                    .await;
                writer.send_fin_if_needed().await;
                return;
            }
        }
        None => None,
    };

    // Pre-route `sing-uot` magic-domain interception (`udpRelay: false` rejects before TCP routing).
    if target.is_uot_v2() || target.is_uot_v1() {
        let _sub_policy = sub_policy;
        #[cfg(not(feature = "udp-relay"))]
        {
            let _ = ctx.send_synack(sid, peer_version, Some("UDP relay disabled")).await;
            writer.send_fin_if_needed().await;
            return;
        }
        #[cfg(feature = "udp-relay")]
        {
            if !ctx.udp_relay {
                let _ = ctx.send_synack(sid, peer_version, Some("UDP relay disabled")).await;
                writer.send_fin_if_needed().await;
                return;
            }
            let Some(udp_dispatcher) = ctx.udp_dispatcher.as_ref() else {
                let _ = ctx
                    .send_synack(sid, peer_version, Some("UDP dispatcher unavailable"))
                    .await;
                writer.send_fin_if_needed().await;
                return;
            };
            serve_anytls_uot_stream(
                sid,
                peer_version,
                target.is_uot_v2(),
                reader,
                writer,
                &ctx,
                Arc::clone(udp_dispatcher),
                setup_deadline,
                &cancel,
            )
            .await;
            return;
        }
    }

    let (host, port) = match target {
        TargetAddress::Ipv4 { address, port } => (
            SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::from(address))),
            port,
        ),
        TargetAddress::Ipv6 { address, port } => (
            SocksConnectHost::Ip(IpAddr::V6(Ipv6Addr::from(address))),
            port,
        ),
        TargetAddress::Domain { name, port } => {
            (SocksConnectHost::Domain(name.into_bytes().into_boxed_slice()), port)
        }
    };
    if port == 0 {
        let _ = ctx.send_synack(sid, peer_version, Some("invalid destination")).await;
        writer.send_fin_if_needed().await;
        return;
    }

    let pending = PendingSocksConnect::for_inbound(
        host,
        port,
        Vec::new(),
        Some(Arc::clone(&ctx.identity)),
        weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::AnyTls,
                account_id: ctx.auth_user.account_id.clone(),
                name: ctx.auth_user.name.clone(),
            },
        ),
    )
    .with_endpoint_context(ctx.endpoint.clone());
    if !dispatcher.accepts_target(pending.host()) {
        let _ = ctx.send_synack(sid, peer_version, Some("address rejected")).await;
        writer.send_fin_if_needed().await;
        return;
    }
    let (mut cr, mut cw) = (reader, writer);
    let mut synack_sent = false;
    match dispatcher.precheck_static_route(&pending, ctx.verified_peer, &cancel) {
        Ok(()) => {}
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            if !ctx.send_synack(sid, peer_version, None).await {
                return;
            }
            let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                dispatcher.dns_hijack(),
                Arc::clone(&ctx.identity),
                &pending,
                ctx.verified_peer,
                None,
                &mut cr,
                &mut cw,
                Vec::new(),
                &cancel,
            )
            .await;
            cw.send_fin_if_needed().await;
            return;
        }
        Err(TcpDispatchError::RouteDropped) => {
            cw.send_fin_if_needed().await;
            return;
        }
        Err(_) => {
            let _ = ctx.send_synack(sid, peer_version, Some("blocked by route")).await;
            cw.send_fin_if_needed().await;
            return;
        }
    }

    let reg_guard = ctx.services_registry.register();
    let mut sniff_source = AnyTlsSniffSource {
        reader: &mut cr,
        ctx: &ctx,
        sid,
        peer_version,
        synack_sent: &mut synack_sent,
        prefix: Vec::new(),
        last_sniff_protocol: None,
    };
    let outcome = dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: Some(reg_guard.id()),
            deadline: setup_deadline,
            cancel: &cancel,
            scope: None,
            source: ctx.verified_peer,
            sniff_source: Some(&mut sniff_source),
            report_route_drop: true,
        })
        .await;
    let sniff_prefix = sniff_source.prefix;
    let sniff_protocol = sniff_source.last_sniff_protocol;
    let ready = match outcome {
        Ok(NativeDispatch::UploadReady(ready)) => ready,
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            if !synack_sent && !ctx.send_synack(sid, peer_version, None).await {
                return;
            }
            let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                dispatcher.dns_hijack(),
                Arc::clone(&ctx.identity),
                &pending,
                ctx.verified_peer,
                sniff_protocol,
                &mut cr,
                &mut cw,
                sniff_prefix,
                &cancel,
            )
            .await;
            cw.send_fin_if_needed().await;
            return;
        }
        Err(TcpDispatchError::RouteDropped) => {
            cw.send_fin_if_needed().await;
            return;
        }
        Ok(NativeDispatch::Blocked) | Err(TcpDispatchError::RouteRejected) => {
            if !synack_sent {
                let _ = ctx.send_synack(sid, peer_version, Some("blocked by route")).await;
            }
            cw.send_fin_if_needed().await;
            return;
        }
        Err(_) => {
            if !synack_sent {
                let _ = ctx.send_synack(sid, peer_version, Some("outbound dial failed")).await;
            }
            cw.send_fin_if_needed().await;
            return;
        }
    };

    if !synack_sent && !ctx.send_synack(sid, peer_version, None).await {
        return;
    }

    let selected_outbound = ready.selected_outbound_index();
    let user_policy = ctx.auth_user.control.policy.as_deref();
    let timeouts = dispatcher
        .effective_stream_timeouts(
            Some(&ctx.inbound_tag),
            user_policy,
            selected_outbound,
        )
        .map(|timeouts| {
            timeouts.with_live_counters(dispatcher.live_conn_counters(Some(reg_guard.id())))
        });
    let guarded = ready.with_policy_guard(sub_policy, timeouts);
    let mut report = AsyncRawSocksSessionReport::new_report();
    let admitted_at = Instant::now();
    let observer = NullMuxObserver;
    let client_preferred_write_chunk = cw.preferred_write_chunk();
    let _ = Box::pin(guarded.serve_ready_split_io_aligned(
        &mut cr,
        &mut cw,
        ctx.local_addr,
        sniff_prefix,
        SocksReplyVersion::V5,
        true,
        setup_deadline,
        admitted_at,
        &cancel,
        &observer,
        &mut report,
        client_preferred_write_chunk,
    ))
    .await;
    cw.send_fin_if_needed().await;

    let outbound_tag =
        selected_outbound.and_then(|idx| ctx.outbound_tags.get(idx).map(Box::as_ref));
    let counters = crate::native_socks_transport::NativeFrontendReport::counters_mut(&mut report);
    ctx.stats.record_bytes(
        Some(&ctx.inbound_tag),
        outbound_tag,
        Some(&ctx.auth_user.account_id),
        counters.uplink.committed_bytes,
        counters.downlink.committed_bytes,
    );
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Handles both UoT v2 connect single-target and UoT v1/v2 multi-target NAT pool loops with shared session permit and byte accounting"
)]
async fn serve_anytls_uot_stream(
    sid: u32,
    peer_version: u8,
    is_v2: bool,
    mut reader: AnyTlsServerReader,
    mut writer: AnyTlsServerWriter,
    ctx: &AnyTlsSessionContext,
    udp_dispatcher: Arc<dyn crate::udp_hooks::UdpDispatcher>,
    setup_deadline: Instant,
    cancel: &CancellationToken,
) {
    let Ok(session_permit) = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&ctx.resource_budgets),
        &ctx.inbound_tag,
        ctx.udp_nat,
    ) else {
        let _ = ctx
            .send_synack(sid, peer_version, Some("maxUdpSessions exceeded"))
            .await;
        writer.send_fin_if_needed().await;
        return;
    };
    let rate_limiter = ctx
        .admitted_policy
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let is_connect = if is_v2 {
        let Ok(flag) = select_establishment(reader.read_u8(), Some(setup_deadline), cancel).await
        else {
            writer.send_fin_if_needed().await;
            return;
        };
        flag == 1
    } else {
        false
    };

    if is_v2 && is_connect {
        let _udp_session_permit = session_permit;
        let Ok(dest) = select_establishment(
            decode_socks5_addr_async(&mut reader),
            Some(setup_deadline),
            cancel,
        )
        .await
        else {
            let _ = ctx
                .send_synack(sid, peer_version, Some("invalid UoT destination"))
                .await;
            writer.send_fin_if_needed().await;
            return;
        };
        let dest_port = dest.port();
        let capture_domain = ctx.endpoint.netns_capture_domain();
        let open = match udp_dispatcher
            .open_destination(
                crate::udp_hooks::UdpDestinationOpenRequest {
                    logical: dest,
                    deadline: setup_deadline,
                    scope: None,
                    source: ctx.verified_peer,
                    inbound: Some(Arc::clone(&ctx.identity)),
                    origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                        unassigned_host: false,
                    },
                    principal: weneed_routing_core::InboundPrincipal::authenticated(
                        weneed_routing_core::OwnedInboundUser::Account {
                            protocol: weneed_routing_core::AccountProtocol::AnyTls,
                            account_id: ctx.auth_user.account_id.clone(),
                            name: ctx.auth_user.name.clone(),
                        },
                    ),
                    initial_payload: None,
                    dscp: None,
                },
                cancel,
            )
            .await
        {
            Ok(open) => open,
            Err(crate::udp_hooks::UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept))
                if udp_dispatcher.dns_hijack().is_some() =>
            {
                let user = weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Account {
                        protocol: weneed_routing_core::AccountProtocol::AnyTls,
                        account_id: ctx.auth_user.account_id.clone(),
                        name: ctx.auth_user.name.clone(),
                    },
                );
                let Ok(open) = crate::udp_hooks::UdpConnection::open_dns_hijack(
                    udp_dispatcher.dns_hijack(),
                    crate::udp_hooks::UdpDnsHijackRequest {
                        identity: Arc::clone(&ctx.identity),
                        source: ctx.verified_peer,
                        target_port: dest_port,
                        source_rewritten: ctx.endpoint.is_source_rewritten(),
                        principal: &user,
                        capture_domain,
                    },
                    cancel.clone(),
                ) else {
                    let _ = ctx
                        .send_synack(sid, peer_version, Some("DNS hijack failed"))
                        .await;
                    writer.send_fin_if_needed().await;
                    return;
                };
                open
            }
            Err(_) => {
                let _ = ctx.send_synack(sid, peer_version, Some("UDP open failed")).await;
                writer.send_fin_if_needed().await;
                return;
            }
        };
        let outbound_idx = open.outbound_index;
        let Some(conn) = open.connection else {
            let _ = ctx.send_synack(sid, peer_version, Some("UDP blocked")).await;
            writer.send_fin_if_needed().await;
            return;
        };
        let _udp_stream_permit = open.stream;
        if !ctx.send_synack(sid, peer_version, None).await {
            return;
        }
        let (mut udp_rd, mut udp_wr) = conn.split();
        let mut uot_rd = UotLengthReader::new(TokioUotIo(reader));
        let mut up_bytes = 0u64;
        let mut down_bytes = 0u64;
        let udp_idle = udp_dispatcher
            .effective_udp_idle_timeout(
                Some(&ctx.inbound_tag),
                ctx.auth_user.control.policy.as_deref(),
                Some(outbound_idx),
            )
            .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
        let mut last_active = tokio::time::Instant::now();

        loop {
            let idle_deadline = udp_idle.map(|d| last_active + d);
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = crate::connection_policy::sleep_until_optional(idle_deadline) => break,
                up = uot_rd.recv() => {
                    let Ok(pkt) = up else { break };
                    if pkt.len() > MAX_ANYTLS_UDP_FRAME {
                        break;
                    }
                    if let Some(limiter) = rate_limiter.as_ref()
                        && limiter.try_consume_udp_upload(pkt.len()).is_err()
                    {
                        continue;
                    }
                    if udp_wr.send(&pkt).await.is_err() {
                        break;
                    }
                    last_active = tokio::time::Instant::now();
                    up_bytes += pkt.len() as u64;
                }
                dn = udp_rd.recv() => {
                    let Ok(pkt) = dn else { break };
                    let Ok(plen) = u16::try_from(pkt.len()) else { continue };
                    if let Some(limiter) = rate_limiter.as_ref()
                        && limiter.try_consume_udp_download(pkt.len()).is_err()
                    {
                        continue;
                    }
                    let header_buf = plen.to_be_bytes();
                    if writer.write_all(&header_buf).await.is_err()
                        || writer.write_all(&pkt).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        break;
                    }
                    last_active = tokio::time::Instant::now();
                    down_bytes += pkt.len() as u64;
                }
            }
        }
        let _ = writer.shutdown().await;
        writer.send_fin_if_needed().await;
        let outbound_tag = ctx.outbound_tags.get(outbound_idx).map(Box::as_ref);
        ctx.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            up_bytes,
            down_bytes,
        );
        return;
    }

    // UoT v2 non-connect (`isConnect == 0`): drain ignored SOCKS5 destination header before AddrParser packets.
    if is_v2
        && select_establishment(
            decode_socks5_addr_async(&mut reader),
            Some(setup_deadline),
            cancel,
        )
        .await
        .is_err()
    {
        let _ = ctx
            .send_synack(sid, peer_version, Some("invalid UoT header"))
            .await;
        writer.send_fin_if_needed().await;
        return;
    }

    if !ctx.send_synack(sid, peer_version, None).await {
        return;
    }

    let mut uot_rd = UotMultiReader::new(TokioUotIo(reader));
    let dns_hijack = udp_dispatcher.dns_hijack();
    let capture_domain = ctx.endpoint.netns_capture_domain();
    let udp_idle_base = udp_dispatcher
        .effective_udp_idle_timeout(
            Some(&ctx.inbound_tag),
            ctx.auth_user.control.policy.as_deref(),
            None,
        )
        .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
    let (pool, mut reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            udp_dispatcher,
            Some(Arc::clone(&ctx.resource_budgets)),
            Some(Arc::clone(&ctx.identity)),
            ctx.verified_peer,
            None,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::AnyTls,
                    account_id: ctx.auth_user.account_id.clone(),
                    name: ctx.auth_user.name.clone(),
                },
            ),
            ctx.udp_nat,
            cancel.clone(),
        )
        .with_dns_hijack(dns_hijack)
        .with_local_addr(Some(ctx.local_addr))
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(ctx.establishment_timeout)
        .with_source_rewritten(ctx.endpoint.is_source_rewritten())
        .with_max_payload_bytes(MAX_ANYTLS_UDP_FRAME)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();
    let mut frame_buf = Vec::with_capacity(2048);

    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            pkt = reply_rx.recv() => {
                let Some(reply) = pkt else { break };
                let Ok(dlen) = u16::try_from(reply.payload.len()) else { continue };
                frame_buf.clear();
                if encode_addr_parser_dest(&mut frame_buf, &reply.source).is_err() {
                    continue;
                }
                frame_buf.extend_from_slice(&dlen.to_be_bytes());
                frame_buf.extend_from_slice(&reply.payload);
                if writer.write_all(&frame_buf).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
            }
            rec = uot_rd.recv() => {
                let Ok((dst, data)) = rec else { break };
                if data.len() > MAX_ANYTLS_UDP_FRAME {
                    continue;
                }
                let plen = data.len() as u64;
                if let Ok(outcome) = pool.send_to(dst, data).await
                    && !outcome.blocked
                {
                    *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                }
            }
        }
    }

    pool.close().await;
    let _ = writer.shutdown().await;
    writer.send_fin_if_needed().await;

    let mut all_outbounds: HashSet<usize> = up_totals.keys().copied().collect();
    all_outbounds.extend(down_totals.keys().copied());
    for idx in all_outbounds {
        let up = up_totals.get(&idx).copied().unwrap_or(0);
        let down = down_totals.get(&idx).copied().unwrap_or(0);
        let outbound_tag = ctx.outbound_tags.get(idx).map(Box::as_ref);
        ctx.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            up,
            down,
        );
    }
}

#[cfg(test)]
mod anytls_inbound_edge_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn cancelled_data_reservation_does_not_starve_fin() {
        for explicit in [true, false] {
            let (tx, mut rx) = mpsc::channel(1);
            let held = tx.clone().try_reserve_owned().expect("fill wire queue");
            let mut writer = AnyTlsServerWriter::new(77, tx, Arc::new(AtomicBool::new(false)), None);
            std::future::poll_fn(|cx| {
                assert!(Pin::new(&mut writer).poll_write(cx, b"cancelled").is_pending());
                Poll::Ready(())
            }).await;
            drop(held);
            tokio::time::timeout(Duration::from_secs(20), async {
                if explicit {
                    writer.shutdown().await.expect("close writer");
                } else {
                    writer.send_fin_if_needed().await;
                }
            }).await.expect("the cancelled data slot must be reusable");
            drop(writer);
            assert!(matches!(rx.try_recv(), Ok(ServerWireMsg::Control { sid: 77, cmd: Command::Fin, .. })));
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn anytls_mux_carrier_allows_one_user_connection_and_caps_substreams() {
        let policy_json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "profiles": {
                        "strict": {
                            "maxUserConnections": 1,
                            "ipLimit": { "maxIps": 1, "action": "evictOldest", "graceSecs": 0 }
                        }
                    }
                }
            },
            "inbound": [{
                "tag": "vless-a15",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111", "policy": "strict"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(policy_json).unwrap();
        let enforcer = Arc::new(crate::PolicyEnforcer::new(
            parsed.connection_policy().clone(),
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        ));
        let control = weneed_config_adapter::NativeAccountControl {
            policy: Some(Box::from("strict")),
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
        };
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));

        // Positive: carrier admission consumes 0 maxUserConnections slots (so maxUserConnections=1 does NOT self-lock!).
        let carrier = Arc::new(
            enforcer
                .admit_carrier_session("anytls-a15", None, Some(("acc-1", &control)), Some(ip1))
                .expect("carrier admission must succeed"),
        );
        let sub1 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("first substream under maxUserConnections=1 must succeed");

        // Negative 1: second concurrent substream MUST be rejected (no bypass!).
        assert!(
            carrier.try_admit_substream(CancellationToken::new()).is_err(),
            "second concurrent substream must fail when maxUserConnections=1"
        );

        // Positive 2: dropping sub1 frees the slot so a subsequent substream succeeds.
        drop(sub1);
        let _sub2 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("sequential substream after prior drop must succeed");

        // Negative 2: ipLimit=1 still applies at carrier admission (2nd IP evicts or rejects cleanly).
        let carrier_watch = carrier.watch();
        let _carrier2 = enforcer
            .admit_carrier_session("anytls-a15", None, Some(("acc-1", &control)), Some(ip2))
            .expect("second IP under ipLimit=1 evicts first carrier");
        assert!(
            carrier_watch.is_cancelled_or_expired(),
            "first carrier watch must observe ipLimit eviction"
        );
        assert!(
            carrier.try_admit_substream(CancellationToken::new()).is_err(),
            "evicted carrier must reject new substreams"
        );
    }

    #[tokio::test]
    async fn server_writer_keeps_large_control_frame_intact_while_splitting_psh_data() {
        use std::fmt::Write as _;

        let mut scheme_text = String::from("stop=8\n0=30-30\n");
        let mut idx = 1usize;
        while scheme_text.len() <= 20_000 {
            writeln!(scheme_text, "{idx}=100-200,c,50-100").expect("append padding line");
            idx += 1;
        }
        let parsed_scheme = PaddingScheme::from_wire_update(scheme_text.as_bytes())
            .expect("constructed padding scheme above 20 KiB must be valid");
        let scheme_bytes = parsed_scheme.raw_scheme().to_vec();
        assert!(
            scheme_bytes.len() > 20_000 && scheme_bytes.len() <= MAX_DATA_LEN,
            "scheme length {} must exceed 16,377 B and stay within u16::MAX",
            scheme_bytes.len()
        );

        let (wire_wr, mut wire_rd) = tokio::io::duplex(256 * 1024);
        let (tx, rx) = mpsc::channel::<ServerWireMsg>(8);
        let cancel = CancellationToken::new();
        let writer_task = tokio::spawn(run_anytls_writer(
            wire_wr,
            rx,
            cancel.clone(),
            Some(16_377),
        ));

        let data_payload = vec![0x5a_u8; 20_000];
        tx.send(ServerWireMsg::Control {
            cmd: Command::UpdatePaddingScheme,
            sid: 0,
            data: scheme_bytes.clone(),
        })
        .await
        .expect("enqueue UpdatePaddingScheme");
        tx.send(ServerWireMsg::Data {
            sid: 7,
            data: data_payload.clone(),
        })
        .await
        .expect("enqueue Psh data");
        drop(tx);

        // First wire frame must be the single intact UpdatePaddingScheme control message.
        let mut hdr_buf = [0_u8; FRAME_HEADER_LEN];
        wire_rd
            .read_exact(&mut hdr_buf)
            .await
            .expect("read control frame header");
        let ctrl_hdr = FrameHeader::decode(&hdr_buf).expect("decode control header");
        assert_eq!(ctrl_hdr.command, Command::UpdatePaddingScheme);
        assert_eq!(ctrl_hdr.stream_id, 0);
        assert_eq!(usize::from(ctrl_hdr.data_len), scheme_bytes.len());
        let mut ctrl_body = vec![0_u8; usize::from(ctrl_hdr.data_len)];
        wire_rd
            .read_exact(&mut ctrl_body)
            .await
            .expect("read control body");
        assert_eq!(ctrl_body, scheme_bytes);
        let round_tripped = PaddingScheme::from_wire_update(&ctrl_body)
            .expect("client must parse full server UpdatePaddingScheme frame");
        assert_eq!(round_tripped.md5_hex(), parsed_scheme.md5_hex());

        // Following stream data must still split at the 16,377-byte aligned payload cap.
        let mut rebuilt = Vec::new();
        let mut psh_lens = Vec::new();
        while rebuilt.len() < data_payload.len() {
            wire_rd
                .read_exact(&mut hdr_buf)
                .await
                .expect("read Psh frame header");
            let hdr = FrameHeader::decode(&hdr_buf).expect("decode Psh header");
            assert_eq!(hdr.command, Command::Psh);
            assert_eq!(hdr.stream_id, 7);
            let len = usize::from(hdr.data_len);
            psh_lens.push(len);
            let mut chunk = vec![0_u8; len];
            wire_rd.read_exact(&mut chunk).await.expect("read Psh body");
            rebuilt.extend_from_slice(&chunk);
        }
        assert_eq!(psh_lens, vec![16_377, 20_000 - 16_377]);
        assert_eq!(rebuilt, data_payload);
        assert!(!cancel.is_cancelled());
        writer_task.await.expect("writer task join");
    }

    #[tokio::test]
    async fn server_writer_fails_closed_on_oversized_control_message() {
        let (wire_wr, mut wire_rd) = tokio::io::duplex(64 * 1024);
        let (tx, rx) = mpsc::channel::<ServerWireMsg>(4);
        let cancel = CancellationToken::new();
        let writer_task = tokio::spawn(run_anytls_writer(
            wire_wr,
            rx,
            cancel.clone(),
            Some(16_377),
        ));

        tx.send(ServerWireMsg::Control {
            cmd: Command::UpdatePaddingScheme,
            sid: 0,
            data: vec![b'a'; MAX_DATA_LEN + 1],
        })
        .await
        .expect("enqueue oversized control message");
        drop(tx);

        writer_task.await.expect("writer task join");
        assert!(
            cancel.is_cancelled(),
            "oversized control message must cancel session instead of splitting"
        );
        let mut leaked = Vec::new();
        wire_rd
            .read_to_end(&mut leaked)
            .await
            .expect("read remaining wire bytes");
        assert!(
            leaked.is_empty(),
            "no partial or split control bytes may be written"
        );
    }
}
