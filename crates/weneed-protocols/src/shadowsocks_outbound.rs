#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native `protocol: "shadowsocks"` TCP, `sing-UoT` (v1/v2), `sing-mux`,
//! and Native/carrier UDP outbound drivers.

#[cfg(feature = "udp-relay")]
use std::collections::VecDeque;
use std::io;
#[cfg(feature = "udp-relay")]
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "udp-relay")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::oneshot;
#[cfg(feature = "udp-relay")]
use tokio::sync::{mpsc, watch};
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::ShadowsocksUdpEncoding;
use weneed_config_adapter::{NativeShadowsocksOutboundPlan, ShadowsocksMethod};
use weneed_routing_core::{Destination, Host, Network};
use zeroize::Zeroizing;

#[cfg(feature = "udp-relay")]
use crate::anytls_uot::{
    UotAsyncWrite, UotLengthReader, UotMultiReader,
    encode_addr_parser_dest, encode_socks5_addr,
};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamEndPolicy,
};
use weneed_platform_net::ntp_clock::NtpClock;
#[cfg(feature = "udp-relay")]
use weneed_platform_net::platform_network::LeasedUdpSocket;
use crate::shadowsocks_replay::PingPongBloomFilter;
use crate::shadowsocks_stream::{
    ClientStreamReader, ClientStreamWriter, DecodedWireTarget, ClientMuxBridge,
};
#[cfg(feature = "udp-relay")]
use crate::shadowsocks_udp::ShadowsocksUdpClientState;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::native_socks_transport::StreamUploadEnd;
use crate::vless_raw_io::{EstablishmentAdmission, Http2Carrier, OwnedRawIo};
use crate::vless_raw_state::{RawSessionFacts, VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use weneed_reality_server_flight::CancellationToken;

const FIRST_PAYLOAD_COALESCE_WAIT: Duration = Duration::from_millis(100);
#[cfg(feature = "udp-relay")]
const MAX_UDP_READ_FRAME: usize = 65_536;

#[cfg(test)]
pub(crate) mod stream_tests;

#[cfg(feature = "udp-relay")]
fn uot_v2_destination() -> io::Result<Destination> {
    let domain = weneed_routing_core::DomainName::new("sp.v2.udp-over-tcp.arpa")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UoT v2 magic domain"))?;
    Ok(Destination::new(Network::Tcp, Host::Domain(domain), 0))
}

#[cfg(feature = "udp-relay")]
fn uot_v1_destination() -> io::Result<Destination> {
    let domain = weneed_routing_core::DomainName::new("sp.udp-over-tcp.arpa")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UoT v1 magic domain"))?;
    Ok(Destination::new(Network::Tcp, Host::Domain(domain), 0))
}

#[must_use]
pub fn sing_mux_destination() -> Destination {
    const MAGIC_HOST: &str = "sp.mux.sing-box.arpa";
    const MAGIC_HOST_LEN: usize = MAGIC_HOST.len();
    const _: () = assert!(MAGIC_HOST_LEN > 0 && MAGIC_HOST_LEN <= 255);
    let host = match weneed_routing_core::DomainName::new(MAGIC_HOST) {
        Ok(domain) => Host::Domain(domain),
        Err(_) => Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
    };
    Destination::new(Network::Tcp, host, 444)
}

#[cfg(feature = "transport-ws")]
pub type ShadowsocksWsMaintenance =
    crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>>;

#[cfg(feature = "transport-ws")]
pub type ShadowsocksWsRetirement =
    crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>>;

pub struct ShadowsocksUploadReady {
    pub reader: ShadowsocksClientStreamReader,
    pub writer: ShadowsocksClientStreamWriter,
    network_lease_id: Option<u64>,
    #[cfg(feature = "transport-ws")]
    pub maintenance: Option<ShadowsocksWsMaintenance>,
}

impl ShadowsocksUploadReady {
    pub fn new(
        io: OwnedRawIo,
        admission: EstablishmentAdmission,
        plan: &NativeShadowsocksOutboundPlan,
        target: Destination,
        response_bloom: Arc<PingPongBloomFilter>,
        ntp_clock: Option<Arc<NtpClock>>,
        #[cfg(feature = "transport-ws")] maintenance: Option<ShadowsocksWsMaintenance>,
    ) -> Self {
        let network_lease_id = io.network_lease_id();
        let facts = io.facts();
        let whole_connection_close = io.is_ws();
        let http2 = io.http2_carrier();
        #[cfg(feature = "transport-xhttp")]
        let mut io = io;
        #[cfg(feature = "transport-xhttp")]
        let xhttp_mode = io.xhttp_mode();
        #[cfg(feature = "transport-ws")]
        let ws_retirement = io.ws_retirement();
        #[cfg(feature = "transport-mkcp")]
        let mkcp_peer_close = io.mkcp_peer_close();

        let (read_half, write_half) = tokio::io::split(io);
        let (salt_tx, salt_rx) = oneshot::channel();
        let session_id = format!("ss-{}", crate::stats_hooks::format_destination(&target));

        let reader = ShadowsocksClientStreamReader {
            method: plan.method(),
            psk: Zeroizing::new(plan.final_key().to_vec()),
            response_bloom,
            ntp_clock: ntp_clock.clone(),
            facts: Arc::clone(&facts),
            state: ClientReaderState::AwaitingSalt {
                io: Some(read_half),
                salt_rx,
            },
        };
        let writer = ShadowsocksClientStreamWriter {
            session_id,
            facts,
            admission,
            whole_connection_close,
            http2,
            #[cfg(feature = "transport-xhttp")]
            xhttp_mode,
            #[cfg(feature = "transport-ws")]
            ws_retirement,
            #[cfg(feature = "transport-mkcp")]
            mkcp_peer_close,
            finished_upload: None,
            closed: false,
            state: ClientWriterState::Pending {
                io: Some(write_half),
                method: plan.method(),
                psk_chain: plan.psk_chain().to_vec(),
                target,
                ntp_clock,
                salt_tx: Some(salt_tx),
            },
        };
        Self {
            reader,
            writer,
            network_lease_id,
            #[cfg(feature = "transport-ws")]
            maintenance,
        }
    }

    #[must_use]
    pub const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }
}

enum ClientReaderState {
    AwaitingSalt {
        io: Option<ReadHalf<OwnedRawIo>>,
        salt_rx: oneshot::Receiver<Option<Zeroizing<Vec<u8>>>>,
    },
    Active(ClientStreamReader<ReadHalf<OwnedRawIo>>),
    Done,
}

pub struct ShadowsocksClientStreamReader {
    method: ShadowsocksMethod,
    psk: Zeroizing<Vec<u8>>,
    response_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
    facts: Arc<RawSessionFacts>,
    state: ClientReaderState,
}

impl NativeSocksRead for ShadowsocksClientStreamReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                ClientReaderState::Done => return Ok(0),
                ClientReaderState::Active(reader) => {
                    let cancel = &self.facts.cancellation;
                    let n = tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            return Err(io::Error::from(io::ErrorKind::Interrupted));
                        }
                        res = reader.read_payload(output) => res?,
                    };
                    if n == 0 {
                        self.state = ClientReaderState::Done;
                        return Ok(0);
                    }
                    self.facts.update(|s| {
                        s.payload_read_bytes += n as u64;
                    });
                    return Ok(n);
                }
                ClientReaderState::AwaitingSalt { io, salt_rx } => {
                    let req_salt = tokio::select! {
                        biased;
                        () = self.facts.cancellation.cancelled() => {
                            return Err(io::Error::from(io::ErrorKind::Interrupted));
                        }
                        res = salt_rx => if let Ok(salt) = res {
                            salt
                        } else {
                            self.state = ClientReaderState::Done;
                            return Ok(0);
                        }
                    };
                    let read_half = io
                        .take()
                        .ok_or_else(|| io::Error::other("missing Shadowsocks read half"))?;
                    let reader = ClientStreamReader::new(
                        read_half,
                        self.method,
                        self.psk.clone(),
                        req_salt,
                        Arc::clone(&self.response_bloom),
                        self.ntp_clock.clone(),
                    );
                    self.state = ClientReaderState::Active(reader);
                }
            }
        }
    }
}

enum ClientWriterState {
    Pending {
        io: Option<WriteHalf<OwnedRawIo>>,
        method: ShadowsocksMethod,
        psk_chain: Vec<Zeroizing<Vec<u8>>>,
        target: Destination,
        ntp_clock: Option<Arc<NtpClock>>,
        salt_tx: Option<oneshot::Sender<Option<Zeroizing<Vec<u8>>>>>,
    },
    Active(ClientStreamWriter<WriteHalf<OwnedRawIo>>),
    Closed,
}

pub struct ShadowsocksClientStreamWriter {
    session_id: String,
    facts: Arc<RawSessionFacts>,
    admission: EstablishmentAdmission,
    whole_connection_close: bool,
    http2: Http2Carrier,
    #[cfg(feature = "transport-xhttp")]
    xhttp_mode: Option<weneed_xhttp::xhttp_client_request::XhttpClientMode>,
    #[cfg(feature = "transport-ws")]
    ws_retirement: Option<ShadowsocksWsRetirement>,
    #[cfg(feature = "transport-mkcp")]
    mkcp_peer_close: Option<CancellationToken>,
    finished_upload: Option<StreamUploadEnd>,
    closed: bool,
    state: ClientWriterState,
}

impl ShadowsocksClientStreamWriter {
    async fn ensure_connected_with_payload(&mut self, initial: &[u8]) -> io::Result<()> {
        let state = std::mem::replace(&mut self.state, ClientWriterState::Closed);
        match state {
            ClientWriterState::Pending {
                io,
                method,
                psk_chain,
                target,
                ntp_clock,
                salt_tx,
            } => {
                let write_half = io
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
                let (writer, req_salt) = ClientStreamWriter::connect_and_send_header(
                    write_half,
                    method,
                    &psk_chain,
                    &target,
                    initial,
                    ntp_clock.as_deref(),
                )
                .await
                .inspect_err(|err| {
                    self.facts.fail(
                        VlessRawFailure::io(VlessRawPhase::RequestHeader, err)
                            .with_protocol_if_unset("shadowsocks"),
                    );
                })?;
                if let Some(tx) = salt_tx {
                    let _ = tx.send(req_salt);
                }
                self.admission.commit().map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("Shadowsocks network admission failed: {err:?}"),
                    )
                })?;
                self.facts.update(|s| {
                    s.request_submitted_at.get_or_insert_with(Instant::now);
                    if !initial.is_empty() {
                        s.payload_write_accepted_bytes += initial.len() as u64;
                        if s.first_payload_write_at.is_none() {
                            s.first_payload_write_at = Some(Instant::now());
                        }
                    }
                });
                self.state = ClientWriterState::Active(writer);
                Ok(())
            }
            other => {
                self.state = other;
                Ok(())
            }
        }
    }

    fn end_observation(&self, at: Instant) -> StreamUploadEnd {
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return StreamUploadEnd::MkcpUploadClosed { at };
        }
        if self.http2 == Http2Carrier::Legacy {
            return StreamUploadEnd::Http2UploadClosed { at };
        }
        #[cfg(feature = "transport-xhttp")]
        if let Some(mode) = self.xhttp_mode {
            return crate::vless_raw_io::xhttp_upload_end(mode, at);
        }
        if self.whole_connection_close {
            return StreamUploadEnd::WebSocketConnectionClosed { at };
        }
        if matches!(
            self.facts.inspect_io(|state| state.security),
            Some(crate::VlessRawSecurity::Tls | crate::VlessRawSecurity::Reality)
        ) {
            StreamUploadEnd::TlsCloseNotifyFlushed { at }
        } else {
            StreamUploadEnd::TcpWriteShutdown { at }
        }
    }

    async fn finish_upload_inner(&mut self) -> io::Result<StreamUploadEnd> {
        if let Some(obs) = self.finished_upload {
            return Ok(obs);
        }
        if matches!(self.state, ClientWriterState::Pending { .. }) {
            self.ensure_connected_with_payload(&[]).await?;
        }
        match &mut self.state {
            ClientWriterState::Active(writer) => {
                writer.shutdown().await.inspect_err(|error| {
                    self.facts.fail(
                        VlessRawFailure::io(VlessRawPhase::Shutdown, error)
                            .with_protocol_if_unset("shadowsocks"),
                    );
                })?;
                let obs = if self.http2 == Http2Carrier::Grpc {
                    crate::vless_raw_io::grpc_upload_end(&self.facts)?
                } else {
                    let at = Instant::now();
                    self.facts.update(|s| s.write_shutdown_at = Some(at));
                    self.end_observation(at)
                };
                self.finished_upload = Some(obs);
                Ok(obs)
            }
            // A prior abort can discard the unopened writer. No terminal
            // was submitted, so a later observation cannot report success.
            ClientWriterState::Closed if self.facts.cancellation.is_cancelled() => {
                Err(io::ErrorKind::Interrupted.into())
            }
            ClientWriterState::Pending { .. } | ClientWriterState::Closed => {
                Err(io::Error::from(io::ErrorKind::NotConnected))
            }
        }
    }
}

impl NativeSocksWrite for ShadowsocksClientStreamWriter {
    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        self.mkcp_peer_close.clone()
    }

    fn session_id(&self) -> Option<&str> {
        Some(&self.session_id)
    }

    fn first_payload_wait(&self) -> Option<Duration> {
        matches!(self.state, ClientWriterState::Pending { .. })
            .then_some(FIRST_PAYLOAD_COALESCE_WAIT)
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if matches!(self.state, ClientWriterState::Pending { .. }) {
            self.ensure_connected_with_payload(input).await?;
            return Ok(input.len());
        }
        if input.is_empty() {
            return Ok(0);
        }
        let ClientWriterState::Active(writer) = &mut self.state else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        writer.write_payload(input).await.inspect_err(|err| {
            self.facts.fail(
                VlessRawFailure::io(VlessRawPhase::Write, err)
                    .with_protocol_if_unset("shadowsocks"),
            );
        })?;
        self.facts.update(|s| {
            s.payload_write_accepted_bytes += input.len() as u64;
            if s.first_payload_write_at.is_none() {
                s.first_payload_write_at = Some(Instant::now());
            }
        });
        Ok(input.len())
    }


    async fn close_session(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let finish_res = if self.facts.cancellation.is_cancelled() {
            // No terminal write or lazy connection is needed after relay failure.
            self.state = ClientWriterState::Closed;
            Ok(())
        } else if self.finished_upload.is_none() {
            self.finish_upload_inner().await.map(|_| ())
        } else {
            Ok(())
        };
        #[cfg(feature = "transport-ws")]
        if let Some(retirement) = &mut self.ws_retirement {
            let snapshot = retirement.join_retirement().await.into_snapshot();
            self.facts.update(|state| {
                if state.security == Some(crate::VlessRawSecurity::Tls)
                    && let Some(at) = snapshot.tls.and_then(|tls| tls.peer_close_notify_at)
                {
                    state.tls_peer_close_notify_at = Some(at);
                }
                state.ws_closure = Some(snapshot);
            });
        }
        self.state = ClientWriterState::Closed;
        finish_res
    }

    fn skip_graceful_close(&self) {
        self.abort_session();
    }

    fn abort_session(&self) {
        self.facts.cancellation.cancel();
    }
}

impl NativeStreamingWrite for ShadowsocksClientStreamWriter {
    type EndObservation = StreamUploadEnd;

    fn end_policy(&self) -> StreamEndPolicy {
        if self.whole_connection_close {
            StreamEndPolicy::WholeSession
        } else if self.http2 == Http2Carrier::Grpc {
            StreamEndPolicy::FinalResponse
        } else {
            StreamEndPolicy::Duplex
        }
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-ws"))]
    fn end_watch(&self) -> crate::native_socks_transport::StreamEndWatch {
        use crate::native_socks_transport::StreamEndWatch;

        #[cfg(feature = "transport-grpc")]
        if self.http2 == Http2Carrier::Grpc {
            return StreamEndWatch::GrpcResponse(
                crate::grpc_response_drain::GrpcResponseDrainBudget::new(Arc::clone(&self.facts))
            );
        }
        #[cfg(feature = "transport-ws")]
        if let Some(budget) = self.ws_retirement.as_ref().and_then(
            crate::ws_transport::WsMaintenance::<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >::close_budget,
        ) {
            return StreamEndWatch::WebSocket(budget);
        }
        StreamEndWatch::None
    }

    async fn finish_upload(&mut self) -> io::Result<StreamUploadEnd> {
        self.finish_upload_inner().await
    }
}

impl CaptureNativeWrite<ShadowsocksClientStreamWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &ShadowsocksClientStreamWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.capture_writer_facts(&writer.facts, admitted_at)
    }
}

/// Establishes a Shadowsocks stream targeting `sp.mux.sing-box.arpa:444` over `io`
/// for `SingMuxClientSession`.
///
/// # Errors
/// Returns `VlessRawFailure` if cancelled, timed out, header transmission fails, or network
/// admission commit fails.
pub async fn open_shadowsocks_mux_carrier(
    io: OwnedRawIo,
    admission: EstablishmentAdmission,
    plan: &NativeShadowsocksOutboundPlan,
    response_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<ClientMuxBridge, VlessRawFailure> {
    let facts = io.facts();
    let (read_half, write_half) = tokio::io::split(io);
    let mux_dest = sing_mux_destination();
    let connect = ClientStreamWriter::connect_and_send_header(
        write_half,
        plan.method(),
        plan.psk_chain(),
        &mux_dest,
        &[],
        ntp_clock.as_deref(),
    );
    let (writer, req_salt) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(facts.fail(
                VlessRawFailure::new(
                    VlessRawPhase::RequestHeader,
                    VlessRawFailureKind::Cancelled,
                )
                .with_protocol("shadowsocks"),
            ));
        }
        () = tokio::time::sleep_until(deadline.into()) => {
            return Err(facts.fail(
                VlessRawFailure::new(
                    VlessRawPhase::RequestHeader,
                    VlessRawFailureKind::Deadline,
                )
                .with_protocol("shadowsocks"),
            ));
        }
        res = connect => {
            res.map_err(|err| {
                facts.fail(
                    VlessRawFailure::io(VlessRawPhase::RequestHeader, &err)
                        .with_protocol_if_unset("shadowsocks"),
                )
            })?
        }
    };
    admission.commit().map_err(|err| {
        facts.fail(
            VlessRawFailure::new(
                VlessRawPhase::RequestHeader,
                VlessRawFailureKind::Platform(crate::PlatformNetworkError::NetworkAdmission(err)),
            )
            .with_protocol("shadowsocks"),
        )
    })?;
    let reader = ClientStreamReader::new(
        read_half,
        plan.method(),
        Zeroizing::new(plan.final_key().to_vec()),
        req_salt,
        response_bloom,
        ntp_clock,
    );
    Ok(ClientMuxBridge::new(reader, writer))
}

/// Target ownership filter for outbound Native UDP replies.
///
/// - Literal IP targets (`Host::Ip`) strictly require exact IP and port match.
/// - Domain targets (`Host::Domain`) over an authenticated fixed-target
///   Shadowsocks UDP association require case-insensitive domain + port match
///   for domain replies, and admit IP replies (from legacy third-party servers
///   that resolve domains remotely and echo the remote IP) on matching port.
#[derive(Clone, Debug)]
pub struct ShadowsocksUdpReplyGuard {
    target: Destination,
}

impl ShadowsocksUdpReplyGuard {
    #[must_use]
    pub fn new(target: Destination) -> Self {
        Self { target }
    }

    /// Validates that `decoded` matches this guard's expected target host and port.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidData` if the reply source port or host does not match.
    pub fn admit(&self, decoded: &DecodedWireTarget) -> io::Result<()> {
        if decoded.destination.port() != self.target.port() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected Shadowsocks UDP reply source port",
            ));
        }
        let ok = match (self.target.host(), decoded.destination.host()) {
            (Host::Ip(expected), Host::Ip(actual)) => {
                expected.to_canonical() == actual.to_canonical()
            }
            (Host::Domain(expected), Host::Domain(actual)) => {
                expected.as_str().eq_ignore_ascii_case(actual.as_str())
            }
            (Host::Domain(_), Host::Ip(_)) => true,
            (Host::Ip(_), Host::Domain(_)) => false,
        };
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected Shadowsocks UDP reply source host",
            ))
        }
    }
}

#[cfg(feature = "udp-relay")]
const NATIVE_UDP_FAILOVER_CONNECT_BUDGET: Duration = Duration::from_secs(5);

/// Remaining candidate targets for direct Shadowsocks native UDP initial-send failover.
#[cfg(feature = "udp-relay")]
pub struct ShadowsocksNativeUdpFailover {
    pub platform: crate::PlatformNetwork,
    pub remaining: VecDeque<(SocketAddr, Option<IpAddr>)>,
    pub scope: Option<crate::ResolverScope>,
    pub cancel: CancellationToken,
}

/// Remaining candidate targets for detour-backed Shadowsocks native UDP initial-send failover.
#[cfg(feature = "udp-relay")]
pub struct ShadowsocksDetourUdpFailover {
    pub detour: crate::dial_detour_hooks::DetourDialer,
    pub remaining: VecDeque<SocketAddr>,
    pub cancel: CancellationToken,
}

/// Shared native UDP socket slot supporting initial-send local-unreachable failover.
#[cfg(feature = "udp-relay")]
pub struct NativeUdpSocketSlot {
    socket_tx: watch::Sender<Arc<LeasedUdpSocket>>,
    initial_send_done: AtomicBool,
    failover: tokio::sync::Mutex<Option<ShadowsocksNativeUdpFailover>>,
}

#[cfg(feature = "udp-relay")]
impl NativeUdpSocketSlot {
    fn new(socket: LeasedUdpSocket, failover: Option<ShadowsocksNativeUdpFailover>) -> Self {
        let failover = failover.filter(|state| !state.remaining.is_empty());
        let initial_send_done = AtomicBool::new(failover.is_none());
        let (socket_tx, _initial_rx) = watch::channel(Arc::new(socket));
        Self {
            socket_tx,
            initial_send_done,
            failover: tokio::sync::Mutex::new(failover),
        }
    }

    fn subscribe(&self) -> watch::Receiver<Arc<LeasedUdpSocket>> {
        self.socket_tx.subscribe()
    }

    fn current(&self) -> Arc<LeasedUdpSocket> {
        Arc::clone(&self.socket_tx.borrow())
    }

    async fn clear_failover(&self) {
        self.initial_send_done.store(true, Ordering::Release);
        let mut guard = self.failover.lock().await;
        *guard = None;
    }

    async fn send_datagram(&self, wire: &[u8]) -> io::Result<()> {
        if self.initial_send_done.load(Ordering::Acquire) {
            return send_leased_udp_datagram(&self.current(), wire).await;
        }
        let mut guard = self.failover.lock().await;
        if self.initial_send_done.load(Ordering::Acquire) {
            drop(guard);
            return send_leased_udp_datagram(&self.current(), wire).await;
        }
        match send_leased_udp_datagram(&self.current(), wire).await {
            Ok(()) => {
                *guard = None;
                self.initial_send_done.store(true, Ordering::Release);
                Ok(())
            }
            Err(err) => {
                let Some(failover) = guard.take() else {
                    self.initial_send_done.store(true, Ordering::Release);
                    return Err(err);
                };
                if !crate::dial_failover::is_local_unreachable_io_error(&err) {
                    self.initial_send_done.store(true, Ordering::Release);
                    return Err(err);
                }
                let result = self.failover_initial_send(failover, wire, err).await;
                self.initial_send_done.store(true, Ordering::Release);
                result
            }
        }
    }

    async fn failover_initial_send(
        &self,
        mut failover: ShadowsocksNativeUdpFailover,
        wire: &[u8],
        mut last_err: io::Error,
    ) -> io::Result<()> {
        while let Some((addr, source)) = failover.remaining.pop_front() {
            if failover.cancel.is_cancelled() {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let connect_deadline = Instant::now() + NATIVE_UDP_FAILOVER_CONNECT_BUDGET;
            match failover.platform.connect_udp_with_lease(
                crate::PlatformNetworkPurpose::FreedomUdp,
                addr,
                source,
                connect_deadline,
                &failover.cancel,
                failover.scope,
            ) {
                Ok(next_socket) => match send_leased_udp_datagram(&next_socket, wire).await {
                    Ok(()) => {
                        drop(self.socket_tx.send_replace(Arc::new(next_socket)));
                        return Ok(());
                    }
                    Err(send_err)
                        if crate::dial_failover::is_local_unreachable_io_error(&send_err) =>
                    {
                        last_err = send_err;
                        drop(next_socket);
                    }
                    Err(send_err) => return Err(send_err),
                },
                Err(platform_err)
                    if crate::dial_failover::is_local_unreachable_platform_error(&platform_err) =>
                {
                    last_err = platform_network_error_to_io(platform_err);
                }
                Err(platform_err) => return Err(platform_network_error_to_io(platform_err)),
            }
        }
        Err(last_err)
    }
}

#[cfg(feature = "udp-relay")]
type DetourReaderSwap = (
    crate::udp_hooks::UdpReader,
    Arc<Option<weneed_platform_net::connection_budget::StreamPermit>>,
);

/// Internal initial-send failover state for detour-backed Shadowsocks native UDP writers.
#[cfg(feature = "udp-relay")]
pub struct DetourNativeFailoverState {
    failover: ShadowsocksDetourUdpFailover,
    swap_tx: mpsc::Sender<DetourReaderSwap>,
}

#[cfg(feature = "udp-relay")]
async fn send_leased_udp_datagram(socket: &LeasedUdpSocket, wire: &[u8]) -> io::Result<()> {
    let sent = socket.send(wire).await?;
    if sent != wire.len() {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    Ok(())
}

#[cfg(feature = "udp-relay")]
async fn recv_native_udp_datagram(
    socket_rx: &mut watch::Receiver<Arc<LeasedUdpSocket>>,
    buf: &mut [u8],
) -> io::Result<usize> {
    loop {
        let socket = Arc::clone(&*socket_rx.borrow_and_update());
        tokio::select! {
            biased;
            changed = socket_rx.changed() => {
                if changed.is_err() {
                    return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
                }
            }
            res = socket.recv(buf) => {
                match res {
                    Ok(n) => return Ok(n),
                    Err(err) => {
                        if socket_rx.has_changed().unwrap_or(false) {
                            continue;
                        }
                        return Err(err);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
async fn recv_detour_udp_datagram(
    reader: &mut Box<crate::udp_hooks::UdpReader>,
    swap_rx: &mut Option<mpsc::Receiver<DetourReaderSwap>>,
    permit: &mut Arc<Option<weneed_platform_net::connection_budget::StreamPermit>>,
) -> io::Result<Vec<u8>> {
    loop {
        let swap_update = {
            let mut recv_fut = Box::pin(reader.recv());
            loop {
                if let Some(rx) = swap_rx.as_mut() {
                    tokio::select! {
                        biased;
                        swapped = rx.recv() => {
                            match swapped {
                                Some(update) => break update,
                                None => {
                                    // Candidate 0 succeeded and dropped `swap_tx`; disarm
                                    // failover without cancelling the in-flight `recv_fut`.
                                    *swap_rx = None;
                                }
                            }
                        }
                        res = &mut recv_fut => {
                            match res {
                                Ok(pkt) => return Ok(pkt),
                                Err(err) => {
                                    if let Ok(update) = rx.try_recv() {
                                        break update;
                                    }
                                    return Err(tun_udp_error_to_io(err));
                                }
                            }
                        }
                    }
                } else {
                    return recv_fut.await.map_err(tun_udp_error_to_io);
                }
            }
        };
        let (next_reader, next_permit) = swap_update;
        **reader = next_reader;
        *permit = next_permit;
    }
}

#[cfg(feature = "udp-relay")]
async fn send_detour_udp_datagram(
    writer: &mut Box<crate::udp_hooks::UdpWriter>,
    failover: &mut Option<DetourNativeFailoverState>,
    permit: &mut Arc<Option<weneed_platform_net::connection_budget::StreamPermit>>,
    wire: &[u8],
) -> io::Result<()> {
    match Box::pin(writer.send(wire)).await {
        Ok(()) => {
            *failover = None;
            Ok(())
        }
        Err(err) => {
            let Some(mut fo_state) = failover.take() else {
                return Err(tun_udp_error_to_io(err));
            };
            if !is_local_unreachable_tun_udp_error(&err) {
                return Err(tun_udp_error_to_io(err));
            }
            let mut last_err = err;
            while let Some(addr) = fo_state.failover.remaining.pop_front() {
                if fo_state.failover.cancel.is_cancelled() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                let dest = Destination::new(
                    Network::Udp,
                    Host::Ip(addr.ip().to_canonical()),
                    addr.port(),
                );
                let connect_deadline = Instant::now() + NATIVE_UDP_FAILOVER_CONNECT_BUDGET;
                match fo_state
                    .failover
                    .detour
                    .open_udp(dest, connect_deadline, fo_state.failover.cancel.clone())
                    .await
                {
                    Ok(open) => {
                        let Some(conn) = open.connection else {
                            return Err(tun_udp_error_to_io(
                                crate::udp_hooks::UdpDispatchError::Dispatch(
                                    crate::TcpDispatchError::RouteRejected,
                                ),
                            ));
                        };
                        let (next_reader, mut next_writer) = conn.split();
                        match Box::pin(next_writer.send(wire)).await {
                            Ok(()) => {
                                let next_permit = Arc::new(open.stream);
                                **writer = next_writer;
                                *permit = Arc::clone(&next_permit);
                                if let Err(mpsc::error::SendError((unused_reader, _))) =
                                    fo_state.swap_tx.send((next_reader, next_permit)).await
                                {
                                    drop(unused_reader);
                                }
                                return Ok(());
                            }
                            Err(send_err) if is_local_unreachable_tun_udp_error(&send_err) => {
                                last_err = send_err;
                            }
                            Err(send_err) => return Err(tun_udp_error_to_io(send_err)),
                        }
                    }
                    Err(platform_err)
                        if crate::dial_failover::is_local_unreachable_platform_error(
                            &platform_err,
                        ) =>
                    {
                        last_err = crate::udp_hooks::UdpDispatchError::Platform(platform_err);
                    }
                    Err(platform_err) => return Err(platform_network_error_to_io(platform_err)),
                }
            }
            Err(tun_udp_error_to_io(last_err))
        }
    }
}

#[cfg(feature = "udp-relay")]
fn is_local_unreachable_tun_udp_error(err: &crate::udp_hooks::UdpDispatchError) -> bool {
    match err {
        crate::udp_hooks::UdpDispatchError::Platform(platform)
        | crate::udp_hooks::UdpDispatchError::Dispatch(crate::TcpDispatchError::Platform(
            platform,
        )) => crate::dial_failover::is_local_unreachable_platform_error(platform),
        crate::udp_hooks::UdpDispatchError::Io(kind) => {
            crate::dial_failover::is_local_unreachable_io_error_kind(*kind)
        }
        crate::udp_hooks::UdpDispatchError::Selected { error, .. } => {
            is_local_unreachable_tun_udp_error(error)
        }
        _ => false,
    }
}

#[cfg(feature = "udp-relay")]
fn platform_network_error_to_io(err: crate::PlatformNetworkError) -> io::Error {
    use crate::{PlatformIoErrorKind, PlatformNetworkError};

    let kind = match err {
        PlatformNetworkError::Cancelled => io::ErrorKind::Interrupted,
        PlatformNetworkError::DeadlineExceeded => io::ErrorKind::TimedOut,
        PlatformNetworkError::SourceFamilyMismatch => io::ErrorKind::AddrNotAvailable,
        PlatformNetworkError::Create { kind }
        | PlatformNetworkError::Bind { kind }
        | PlatformNetworkError::Connect { kind }
        | PlatformNetworkError::Wait { kind }
        | PlatformNetworkError::Finalize { kind } => match kind {
            PlatformIoErrorKind::ConnectionRefused => io::ErrorKind::ConnectionRefused,
            PlatformIoErrorKind::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
            PlatformIoErrorKind::HostUnreachable | PlatformIoErrorKind::HostDown => {
                io::ErrorKind::HostUnreachable
            }
            PlatformIoErrorKind::NetworkDown => io::ErrorKind::NetworkDown,
            PlatformIoErrorKind::AddressFamilyNotSupported => io::ErrorKind::Unsupported,
            PlatformIoErrorKind::PermissionDenied => io::ErrorKind::PermissionDenied,
            PlatformIoErrorKind::AddressInUse => io::ErrorKind::AddrInUse,
            PlatformIoErrorKind::AddressNotAvailable => io::ErrorKind::AddrNotAvailable,
            PlatformIoErrorKind::TimedOut => io::ErrorKind::TimedOut,
            PlatformIoErrorKind::Other => io::ErrorKind::Other,
        },
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

#[cfg(feature = "udp-relay")]
pub enum ShadowsocksUdpReader {
    Native {
        _slot: Arc<NativeUdpSocketSlot>,
        socket_rx: watch::Receiver<Arc<LeasedUdpSocket>>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        guard: ShadowsocksUdpReplyGuard,
    },
    DetourNative {
        reader: Box<crate::udp_hooks::UdpReader>,
        swap_rx: Option<mpsc::Receiver<DetourReaderSwap>>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        guard: ShadowsocksUdpReplyGuard,
        permit: Arc<Option<weneed_platform_net::connection_budget::StreamPermit>>,
    },
    UotV2(UotLengthReader<ClientStreamReader<ReadHalf<OwnedRawIo>>>),
    UotV2Multi(UotMultiReader<ClientStreamReader<ReadHalf<OwnedRawIo>>>),
    UotV1(UotMultiReader<ClientStreamReader<ReadHalf<OwnedRawIo>>>),
}

#[cfg(feature = "udp-relay")]
pub enum ShadowsocksUdpWriter {
    Native {
        slot: Arc<NativeUdpSocketSlot>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        target: Destination,
    },
    DetourNative {
        writer: Box<crate::udp_hooks::UdpWriter>,
        failover: Option<DetourNativeFailoverState>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        target: Destination,
        permit: Arc<Option<weneed_platform_net::connection_budget::StreamPermit>>,
    },
    UotV2 {
        io: ClientStreamWriter<WriteHalf<OwnedRawIo>>,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: Option<ShadowsocksWsMaintenance>,
    },
    UotV2Multi {
        io: ClientStreamWriter<WriteHalf<OwnedRawIo>>,
        fixed_addr: Vec<u8>,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: Option<ShadowsocksWsMaintenance>,
    },
    UotV1 {
        io: ClientStreamWriter<WriteHalf<OwnedRawIo>>,
        fixed_addr: Vec<u8>,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: Option<ShadowsocksWsMaintenance>,
    },
}

#[cfg(feature = "udp-relay")]
async fn decode_admitted_ss_reply(
    state: &tokio::sync::Mutex<ShadowsocksUdpClientState>,
    guard: &mut ShadowsocksUdpReplyGuard,
    pkt: &[u8],
) -> Option<Vec<u8>> {
    let (decoded, payload) = {
        let mut st = state.lock().await;
        st.decode_reply(pkt).ok()?
    };
    guard.admit(&decoded).ok()?;
    Some(payload)
}

#[cfg(feature = "udp-relay")]
fn tun_udp_error_to_io(err: crate::udp_hooks::UdpDispatchError) -> io::Error {
    use crate::udp_hooks::UdpDispatchError as Error;
    let mut cause = &err;
    while let Error::Selected { error, .. } = cause {
        cause = error;
    }
    let kind = match cause {
        Error::Io(kind) => *kind,
        Error::Dispatch(crate::TcpDispatchError::DeadlineExceeded
            | crate::TcpDispatchError::Platform(crate::PlatformNetworkError::DeadlineExceeded))
        | Error::Platform(crate::PlatformNetworkError::DeadlineExceeded) => io::ErrorKind::TimedOut,
        error if error.revoked() => io::ErrorKind::ConnectionAborted,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

#[cfg(all(test, feature = "udp-relay"))]
#[test]
fn detour_writer_preserves_typed_udp_errors_through_io() {
    use crate::TcpDispatchError;
    use crate::udp_hooks::UdpDispatchError;
    for (error, kind) in [
        (UdpDispatchError::Dispatch(TcpDispatchError::Cancelled), io::ErrorKind::ConnectionAborted),
        (UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded), io::ErrorKind::TimedOut),
        (UdpDispatchError::Io(io::ErrorKind::ConnectionReset), io::ErrorKind::ConnectionReset),
    ] {
        let selected = UdpDispatchError::Selected { index: 4, error: Box::new(error) };
        let raw = tun_udp_error_to_io(selected.clone());
        assert_eq!(raw.kind(), kind);
        assert_eq!(UdpDispatchError::from(raw), selected);
    }
}

#[cfg(feature = "udp-relay")]
impl ShadowsocksUdpReader {
    #[must_use]
    pub const fn supports_multi_target(&self) -> bool {
        matches!(
            self,
            Self::Native { .. }
                | Self::DetourNative { .. }
                | Self::UotV1(_)
                | Self::UotV2Multi(_)
        )
    }

    /// Receives one authenticated UDP reply payload matching the fixed target guard.
    ///
    /// # Errors
    /// Returns an `io::Error` if reading from the underlying socket or `UoT` stream fails.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Native {
                socket_rx,
                state,
                guard,
                ..
            } => {
                let mut buf = vec![0u8; MAX_UDP_READ_FRAME];
                loop {
                    let n = recv_native_udp_datagram(socket_rx, &mut buf).await?;
                    let Some(pkt) = buf.get(..n) else {
                        continue;
                    };
                    if let Some(payload) = decode_admitted_ss_reply(state, guard, pkt).await {
                        return Ok(payload);
                    }
                }
            }
            Self::DetourNative {
                reader,
                swap_rx,
                state,
                guard,
                permit,
            } => loop {
                // Box::pin breaks async recursion between UdpReader <-> ShadowsocksUdpReader.
                let pkt = recv_detour_udp_datagram(reader, swap_rx, permit).await?;
                if let Some(payload) = decode_admitted_ss_reply(state, guard, &pkt).await {
                    return Ok(payload);
                }
            },
            Self::UotV2(reader) => reader.recv().await,
            Self::UotV2Multi(reader) | Self::UotV1(reader) => {
                reader.recv().await.map(|(_, payload)| payload)
            }
        }
    }

    /// Receives one packet preserving the exact decoded Shadowsocks reply destination
    /// for shared multi-target Full-Cone / `udpAssociationMode` handling.
    ///
    /// # Errors
    /// Returns an `io::Error` if reading fails or this reader is connected `sing-UoTv2`.
    pub async fn recv_with_addr(&mut self) -> io::Result<(Destination, Vec<u8>)> {
        match self {
            Self::Native {
                socket_rx, state, ..
            } => {
                let mut buf = vec![0u8; MAX_UDP_READ_FRAME];
                loop {
                    let n = recv_native_udp_datagram(socket_rx, &mut buf).await?;
                    let Some(pkt) = buf.get(..n) else {
                        continue;
                    };
                    let decoded = {
                        let mut st = state.lock().await;
                        st.decode_reply(pkt).ok()
                    };
                    if let Some((target, payload)) = decoded {
                        return Ok((target.destination, payload));
                    }
                }
            }
            Self::DetourNative {
                reader,
                swap_rx,
                state,
                permit,
                ..
            } => loop {
                let pkt = recv_detour_udp_datagram(reader, swap_rx, permit).await?;
                let decoded = {
                    let mut st = state.lock().await;
                    st.decode_reply(&pkt).ok()
                };
                if let Some((target, payload)) = decoded {
                    return Ok((target.destination, payload));
                }
            },
            Self::UotV2Multi(reader) | Self::UotV1(reader) => reader.recv().await,
            Self::UotV2(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "connected sing-UoTv2 does not support multi-target framing",
            )),
        }
    }
}

#[cfg(feature = "udp-relay")]
impl ShadowsocksUdpWriter {
    /// Sends one UDP payload to this writer's fixed target.
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding, payload length validation, or socket/stream write fails.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native {
                slot,
                state,
                target,
            } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                slot.send_datagram(&wire).await
            }
            Self::DetourNative {
                writer,
                failover,
                state,
                target,
                permit,
            } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                send_detour_udp_datagram(writer, failover, permit, &wire).await
            }
            Self::UotV2 { io, .. } => {
                let len = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB")
                })?;
                let mut framed = Vec::with_capacity(2 + payload.len());
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(payload);
                io.uot_write_all(&framed).await
            }
            Self::UotV2Multi { io, fixed_addr, .. } | Self::UotV1 { io, fixed_addr, .. } => {
                let len = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB")
                })?;
                let mut framed = Vec::with_capacity(fixed_addr.len() + 2 + payload.len());
                framed.extend_from_slice(fixed_addr);
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(payload);
                io.uot_write_all(&framed).await
            }
        }
    }

    /// Sends one packet addressed to an arbitrary `target` over a shared multi-target
    /// Shadowsocks association.
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding or transmission fails, or if connected `sing-UoTv2` is used.
    pub async fn send_to(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native { slot, state, .. } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                slot.send_datagram(&wire).await
            }
            Self::DetourNative {
                writer,
                failover,
                state,
                permit,
                ..
            } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                send_detour_udp_datagram(writer, failover, permit, &wire).await
            }
            Self::UotV2Multi { io, .. } | Self::UotV1 { io, .. } => {
                let len = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB")
                })?;
                let mut framed = Vec::with_capacity(64 + 2 + payload.len());
                encode_addr_parser_dest(&mut framed, target)?;
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(payload);
                io.uot_write_all(&framed).await
            }
            Self::UotV2 { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "connected sing-UoTv2 does not support multi-target framing",
            )),
        }
    }

    /// End the upload without withdrawing the remaining reply path.
    ///
    /// # Errors
    /// Returns the original error from a nested datagram writer.
    pub async fn finish_upload(&mut self) -> Result<(), crate::udp_hooks::UdpDispatchError> {
        if let Self::DetourNative { writer, failover, .. } = self {
            *failover = None;
            return writer.finish().await;
        }
        Ok(())
    }

    /// Gracefully retire an association, preserving the inner owner's
    /// distinction between a directional finish and a complete request.
    ///
    /// # Errors
    /// Returns a transport or detour error if the association cannot end.
    pub async fn finish_association(&mut self) -> io::Result<()> {
        if let Self::DetourNative { writer, failover, .. } = self {
            *failover = None;
            return writer.finish_association().await.map_err(tun_udp_error_to_io);
        }
        self.close().await
    }

    /// Closes the underlying UDP association or `UoT` stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if shutting down the underlying detour or `UoT` transport fails.
    pub async fn close(&mut self) -> io::Result<()> {
        match self {
            Self::Native { slot, .. } => {
                slot.clear_failover().await;
                Ok(())
            }
            Self::DetourNative {
                writer, failover, ..
            } => {
                *failover = None;
                Box::pin(writer.close())
                    .await
                    .map_err(tun_udp_error_to_io)
            }
            Self::UotV2 {
                io,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            }
            | Self::UotV2Multi {
                io,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
                ..
            }
            | Self::UotV1 {
                io,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
                ..
            } => {
                let res = io.uot_close().await;
                #[cfg(feature = "transport-ws")]
                if let Some(maintenance) = ws_maintenance {
                    return res.and(maintenance.join_retirement().await.require_closed());
                }
                res
            }
        }
    }
}

/// Builds a native UDP `(reader, writer)` pair bound to a direct leased UDP socket.
///
/// # Errors
/// Returns an `io::Error` if client UDP crypto state initialization fails.
#[cfg(feature = "udp-relay")]
pub fn build_native_udp_pair(
    socket: LeasedUdpSocket,
    plan: &NativeShadowsocksOutboundPlan,
    target: Destination,
    reply_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
) -> io::Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter)> {
    build_native_udp_pair_with_failover(socket, None, plan, target, reply_bloom, ntp_clock)
}

/// Builds a native UDP `(reader, writer)` pair bound to a direct leased UDP socket with
/// optional initial-send local-unreachable candidate failover.
///
/// # Errors
/// Returns an `io::Error` if client UDP crypto state initialization fails.
#[cfg(feature = "udp-relay")]
pub fn build_native_udp_pair_with_failover(
    socket: LeasedUdpSocket,
    failover: Option<ShadowsocksNativeUdpFailover>,
    plan: &NativeShadowsocksOutboundPlan,
    target: Destination,
    reply_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
) -> io::Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter)> {
    let slot = Arc::new(NativeUdpSocketSlot::new(socket, failover));
    let socket_rx = slot.subscribe();
    let state = ShadowsocksUdpClientState::new(
        plan.method(),
        plan.psk_chain().to_vec(),
        reply_bloom,
        ntp_clock,
    )?;
    let state = Arc::new(tokio::sync::Mutex::new(state));
    let guard = ShadowsocksUdpReplyGuard::new(target.clone());
    Ok((
        ShadowsocksUdpReader::Native {
            _slot: Arc::clone(&slot),
            socket_rx,
            state: Arc::clone(&state),
            guard,
        },
        ShadowsocksUdpWriter::Native {
            slot,
            state,
            target,
        },
    ))
}

/// Builds a native UDP `(reader, writer)` pair layered over an upstream detour UDP tunnel.
///
/// # Errors
/// Returns an `io::Error` if client UDP crypto state initialization fails.
#[cfg(feature = "udp-relay")]
pub fn build_detour_native_udp_pair(
    reader: crate::udp_hooks::UdpReader,
    writer: crate::udp_hooks::UdpWriter,
    permit: Option<weneed_platform_net::connection_budget::StreamPermit>,
    plan: &NativeShadowsocksOutboundPlan,
    target: Destination,
    reply_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
) -> io::Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter)> {
    build_detour_native_udp_pair_with_failover(
        reader,
        writer,
        permit,
        None,
        plan,
        target,
        reply_bloom,
        ntp_clock,
    )
}

/// Builds a native UDP `(reader, writer)` pair layered over an upstream detour UDP tunnel
/// with optional initial-send local-unreachable candidate failover.
///
/// # Errors
/// Returns an `io::Error` if client UDP crypto state initialization fails.
#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "Public detour UDP builder extends build_detour_native_udp_pair with optional failover candidates"
)]
pub fn build_detour_native_udp_pair_with_failover(
    reader: crate::udp_hooks::UdpReader,
    writer: crate::udp_hooks::UdpWriter,
    permit: Option<weneed_platform_net::connection_budget::StreamPermit>,
    failover: Option<ShadowsocksDetourUdpFailover>,
    plan: &NativeShadowsocksOutboundPlan,
    target: Destination,
    reply_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
) -> io::Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter)> {
    let state = ShadowsocksUdpClientState::new(
        plan.method(),
        plan.psk_chain().to_vec(),
        reply_bloom,
        ntp_clock,
    )?;
    let state = Arc::new(tokio::sync::Mutex::new(state));
    let guard = ShadowsocksUdpReplyGuard::new(target.clone());
    let permit = Arc::new(permit);
    let (swap_rx, failover_state) = match failover.filter(|fo| !fo.remaining.is_empty()) {
        Some(fo) => {
            let (swap_tx, swap_rx) = mpsc::channel(1);
            (
                Some(swap_rx),
                Some(DetourNativeFailoverState {
                    failover: fo,
                    swap_tx,
                }),
            )
        }
        None => (None, None),
    };
    Ok((
        ShadowsocksUdpReader::DetourNative {
            reader: Box::new(reader),
            swap_rx,
            state: Arc::clone(&state),
            guard,
            permit: Arc::clone(&permit),
        },
        ShadowsocksUdpWriter::DetourNative {
            writer: Box::new(writer),
            failover: failover_state,
            state,
            target,
            permit,
        },
    ))
}

/// Opens a fixed-target `sing-UoT` (v1 or v2) UDP pair over a Shadowsocks stream carrier.
///
/// # Errors
/// Returns `UdpDispatchError` if the plan uses native UDP, header transmission fails, the deadline
/// expires, cancellation fires, or admission commit fails.
#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "public UoT pair opener preserves flat parameters for outbound runtime callers"
)]
pub async fn open_uot_udp_pair(
    io: OwnedRawIo,
    admission: EstablishmentAdmission,
    plan: &NativeShadowsocksOutboundPlan,
    target: &Destination,
    response_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
    deadline: Instant,
    cancel: &CancellationToken,
    #[cfg(feature = "transport-ws")] ws_maintenance: Option<ShadowsocksWsMaintenance>,
) -> Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter), crate::udp_hooks::UdpDispatchError> {
    open_uot_udp_pair_with_mode(
        io,
        admission,
        plan,
        target,
        false,
        response_bloom,
        ntp_clock,
        deadline,
        cancel,
        #[cfg(feature = "transport-ws")]
        ws_maintenance,
    )
    .await
}

/// Opens a `sing-UoT` (v1 or v2) UDP pair over a Shadowsocks stream carrier, optionally enabling
/// multi-target Full-Cone framing for `sing-UoTv2`.
///
/// # Errors
/// Returns `UdpDispatchError` if the plan uses native UDP, address encoding or header transmission
/// fails, the deadline expires, cancellation fires, or admission commit fails.
#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "public UoT pair opener preserves flat parameters for outbound runtime callers"
)]
pub async fn open_uot_udp_pair_with_mode(
    io: OwnedRawIo,
    admission: EstablishmentAdmission,
    plan: &NativeShadowsocksOutboundPlan,
    target: &Destination,
    allow_multi_target: bool,
    response_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
    deadline: Instant,
    cancel: &CancellationToken,
    #[cfg(feature = "transport-ws")] ws_maintenance: Option<ShadowsocksWsMaintenance>,
) -> Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter), crate::udp_hooks::UdpDispatchError> {
    use crate::udp_hooks::UdpDispatchError;

    let use_v2_multi =
        allow_multi_target && plan.udp_encoding() == ShadowsocksUdpEncoding::SingUotV2;
    let (ss_target, initial_payload, fixed_addr) = match plan.udp_encoding() {
        ShadowsocksUdpEncoding::SingUotV2 if use_v2_multi => {
            let mut init = Vec::with_capacity(16);
            init.push(0x00); // isConnect = 0 (multi-target Full-Cone datagram mode)
            let dummy = Destination::new(
                weneed_routing_core::Network::Udp,
                Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                0,
            );
            encode_socks5_addr(&mut init, &dummy)?;
            let mut fixed_addr = Vec::with_capacity(64);
            encode_addr_parser_dest(&mut fixed_addr, target)?;
            (uot_v2_destination()?, init, fixed_addr)
        }
        ShadowsocksUdpEncoding::SingUotV2 => {
            let mut init = Vec::with_capacity(64);
            init.push(0x01); // isConnect = 1
            encode_socks5_addr(&mut init, target)?;
            (uot_v2_destination()?, init, Vec::new())
        }
        ShadowsocksUdpEncoding::SingUotV1 => {
            let mut fixed_addr = Vec::with_capacity(64);
            encode_addr_parser_dest(&mut fixed_addr, target)?;
            (uot_v1_destination()?, Vec::new(), fixed_addr)
        }
        ShadowsocksUdpEncoding::Native => return Err(UdpDispatchError::Unsupported),
    };

    #[cfg(feature = "transport-xhttp")]
    let io = io.with_datagram_shutdown();
    let (read_half, write_half) = tokio::io::split(io);
    let connect = ClientStreamWriter::connect_and_send_header(
        write_half,
        plan.method(),
        plan.psk_chain(),
        &ss_target,
        &initial_payload,
        ntp_clock.as_deref(),
    );
    let (writer, req_salt) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled));
        }
        () = tokio::time::sleep_until(deadline.into()) => {
            return Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::DeadlineExceeded));
        }
        res = connect => res?,
    };
    admission.commit().map_err(|err| {
        UdpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(err))
    })?;
    let reader = ClientStreamReader::new(
        read_half,
        plan.method(),
        Zeroizing::new(plan.final_key().to_vec()),
        req_salt,
        response_bloom,
        ntp_clock,
    );
    Ok(match plan.udp_encoding() {
        ShadowsocksUdpEncoding::SingUotV2 if use_v2_multi => (
            ShadowsocksUdpReader::UotV2Multi(UotMultiReader::new(reader)),
            ShadowsocksUdpWriter::UotV2Multi {
                io: writer,
                fixed_addr,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            },
        ),
        ShadowsocksUdpEncoding::SingUotV2 => (
            ShadowsocksUdpReader::UotV2(UotLengthReader::new(reader)),
            ShadowsocksUdpWriter::UotV2 {
                io: writer,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            },
        ),
        ShadowsocksUdpEncoding::SingUotV1 => (
            ShadowsocksUdpReader::UotV1(UotMultiReader::new(reader)),
            ShadowsocksUdpWriter::UotV1 {
                io: writer,
                fixed_addr,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            },
        ),
        ShadowsocksUdpEncoding::Native => return Err(UdpDispatchError::Unsupported),
    })
}

#[cfg(all(test, feature = "udp-relay"))]
#[path = "unit_tests/shadowsocks_native_udp_failover_tests.rs"]
mod native_udp_failover_tests;
