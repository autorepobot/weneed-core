#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native `protocol: "shadowsocks"` TCP, `sing-UoT` (v1/v2), `sing-mux`,
//! and Native/carrier UDP outbound drivers.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::oneshot;
#[cfg(feature = "tun-tcp")]
use weneed_config_adapter::ShadowsocksUdpEncoding;
use weneed_config_adapter::{NativeShadowsocksOutboundPlan, ShadowsocksMethod};
use weneed_routing_core::{Destination, Host, Network};
use zeroize::Zeroizing;

#[cfg(feature = "tun-tcp")]
use crate::anytls_uot::{
    UotAsyncWrite, UotLengthReader, UotMultiReader,
    encode_addr_parser_dest, encode_socks5_addr,
};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamingRelayReport,
};
use crate::ntp_sync::NtpClock;
#[cfg(feature = "tun-tcp")]
use crate::platform_network::LeasedUdpSocket;
use crate::shadowsocks_replay::PingPongBloomFilter;
use crate::shadowsocks_stream::{
    ClientStreamReader, ClientStreamWriter, DecodedWireTarget, spawn_client_duplex_bridge,
};
#[cfg(feature = "tun-tcp")]
use crate::shadowsocks_udp::ShadowsocksUdpClientState;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_io::{EstablishmentAdmission, OwnedRawIo, VlessRawUploadEnd};
use crate::vless_raw_state::{RawSessionFacts, VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use weneed_reality_server_flight::CancellationToken;

const FIRST_PAYLOAD_COALESCE_WAIT: Duration = Duration::from_millis(100);
#[cfg(feature = "tun-tcp")]
const MAX_UDP_READ_FRAME: usize = 65_536;

#[cfg(feature = "tun-tcp")]
fn uot_v2_destination() -> io::Result<Destination> {
    let domain = weneed_routing_core::DomainName::new("sp.v2.udp-over-tcp.arpa")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UoT v2 magic domain"))?;
    Ok(Destination::new(Network::Tcp, Host::Domain(domain), 0))
}

#[cfg(feature = "tun-tcp")]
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
        let grpc = io.is_grpc();
        #[cfg(feature = "transport-ws")]
        let ws_retirement = io.ws_retirement();
        #[cfg(feature = "transport-mkcp")]
        let mkcp_peer_close = io.mkcp_peer_close();

        let (read_half, write_half) = tokio::io::split(io);
        let (salt_tx, salt_rx) = oneshot::channel();
        let session_id = format!("ss-{}", crate::stats_runtime::format_destination(&target));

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
            grpc,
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
    grpc: bool,
    #[cfg(feature = "transport-ws")]
    ws_retirement: Option<ShadowsocksWsRetirement>,
    #[cfg(feature = "transport-mkcp")]
    mkcp_peer_close: Option<CancellationToken>,
    finished_upload: Option<VlessRawUploadEnd>,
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

    fn end_observation(&self, at: Instant) -> VlessRawUploadEnd {
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return VlessRawUploadEnd::MkcpUploadClosed { at };
        }
        if self.grpc {
            return VlessRawUploadEnd::GrpcRequestEndStream { at };
        }
        if self.whole_connection_close {
            return VlessRawUploadEnd::WebSocketConnectionClosed { at };
        }
        if matches!(
            self.facts.snapshot().security,
            Some(crate::VlessRawSecurity::Tls | crate::VlessRawSecurity::Reality)
        ) {
            VlessRawUploadEnd::TlsCloseNotifyFlushed { at }
        } else {
            VlessRawUploadEnd::TcpWriteShutdown { at }
        }
    }

    async fn finish_upload_inner(&mut self) -> io::Result<VlessRawUploadEnd> {
        if let Some(obs) = self.finished_upload {
            return Ok(obs);
        }
        if matches!(self.state, ClientWriterState::Pending { .. }) {
            self.ensure_connected_with_payload(&[]).await?;
        }
        match &mut self.state {
            ClientWriterState::Active(writer) => {
                writer.shutdown().await?;
                let at = Instant::now();
                self.facts.update(|s| {
                    s.write_shutdown_at = Some(at);
                });
                let obs = self.end_observation(at);
                self.finished_upload = Some(obs);
                Ok(obs)
            }
            ClientWriterState::Pending { .. } => {
                Err(io::Error::from(io::ErrorKind::NotConnected))
            }
            ClientWriterState::Closed => {
                let at = Instant::now();
                let obs = self.end_observation(at);
                self.finished_upload = Some(obs);
                Ok(obs)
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
        let finish_res = if self.finished_upload.is_none() {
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

    fn abort_session(&self) {
        self.facts.cancellation.cancel();
    }
}

impl NativeStreamingWrite for ShadowsocksClientStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    fn whole_connection_close(&self) -> bool {
        self.whole_connection_close
    }

    fn response_end_stops_upload(&self) -> bool {
        self.whole_connection_close || self.grpc
    }

    #[cfg(feature = "transport-grpc")]
    fn response_drain_budget(&self) -> Option<crate::grpc_response_drain::GrpcResponseDrainBudget> {
        self.grpc.then(|| {
            crate::grpc_response_drain::GrpcResponseDrainBudget::new(Arc::clone(&self.facts))
        })
    }

    #[cfg(feature = "transport-ws")]
    fn whole_close_budget(&self) -> Option<crate::ws_transport::WsCloseBudget> {
        self.ws_retirement.as_ref().and_then(
            crate::ws_transport::WsMaintenance::<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >::close_budget,
        )
    }

    async fn finish_upload(&mut self) -> io::Result<VlessRawUploadEnd> {
        self.finish_upload_inner().await
    }
}

impl CaptureNativeWrite<ShadowsocksClientStreamWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &ShadowsocksClientStreamWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.io = writer.facts.snapshot();
        if let Some(at) = self.io.first_payload_write_at {
            self.timings.first_upload_submitted = Some(at.saturating_duration_since(admitted_at));
        }
        self.io.first_payload_write_at
    }
}

impl StreamingRelayReport<ShadowsocksClientStreamWriter> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }

    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }

    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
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
) -> Result<DuplexStream, VlessRawFailure> {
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
    Ok(spawn_client_duplex_bridge(reader, writer))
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

#[cfg(feature = "tun-tcp")]
pub enum ShadowsocksUdpReader {
    Native {
        socket: Arc<LeasedUdpSocket>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        guard: ShadowsocksUdpReplyGuard,
    },
    DetourNative {
        reader: Box<crate::tun_udp_outbound::TunUdpReader>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        guard: ShadowsocksUdpReplyGuard,
        _permit: Arc<Option<crate::connection_budget::StreamPermit>>,
    },
    UotV2(UotLengthReader<ClientStreamReader<ReadHalf<OwnedRawIo>>>),
    UotV2Multi(UotMultiReader<ClientStreamReader<ReadHalf<OwnedRawIo>>>),
    UotV1(UotMultiReader<ClientStreamReader<ReadHalf<OwnedRawIo>>>),
}

#[cfg(feature = "tun-tcp")]
pub enum ShadowsocksUdpWriter {
    Native {
        socket: Arc<LeasedUdpSocket>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        target: Destination,
    },
    DetourNative {
        writer: Box<crate::tun_udp_outbound::TunUdpWriter>,
        state: Arc<tokio::sync::Mutex<ShadowsocksUdpClientState>>,
        target: Destination,
        _permit: Arc<Option<crate::connection_budget::StreamPermit>>,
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

#[cfg(feature = "tun-tcp")]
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

#[cfg(feature = "tun-tcp")]
fn tun_udp_error_to_io(err: crate::tun_udp_outbound::TunUdpError) -> io::Error {
    match err {
        crate::tun_udp_outbound::TunUdpError::Io(kind) => io::Error::new(kind, err.to_string()),
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(feature = "tun-tcp")]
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
                socket,
                state,
                guard,
            } => {
                let mut buf = vec![0u8; MAX_UDP_READ_FRAME];
                loop {
                    let n = socket.recv(&mut buf).await?;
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
                state,
                guard,
                ..
            } => loop {
                // Box::pin breaks async recursion between TunUdpReader <-> ShadowsocksUdpReader.
                let pkt = Box::pin(reader.recv()).await.map_err(tun_udp_error_to_io)?;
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
            Self::Native { socket, state, .. } => {
                let mut buf = vec![0u8; MAX_UDP_READ_FRAME];
                loop {
                    let n = socket.recv(&mut buf).await?;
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
            Self::DetourNative { reader, state, .. } => loop {
                let pkt = Box::pin(reader.recv()).await.map_err(tun_udp_error_to_io)?;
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

#[cfg(feature = "tun-tcp")]
impl ShadowsocksUdpWriter {
    /// Sends one UDP payload to this writer's fixed target.
    ///
    /// # Errors
    /// Returns an `io::Error` if encoding, payload length validation, or socket/stream write fails.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native {
                socket,
                state,
                target,
            } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                let sent = socket.send(&wire).await?;
                if sent != wire.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                Ok(())
            }
            Self::DetourNative {
                writer,
                state,
                target,
                ..
            } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                Box::pin(writer.send(&wire)).await.map_err(tun_udp_error_to_io)?;
                Ok(())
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
            Self::Native { socket, state, .. } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                let sent = socket.send(&wire).await?;
                if sent != wire.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                Ok(())
            }
            Self::DetourNative { writer, state, .. } => {
                let wire = {
                    let mut st = state.lock().await;
                    st.encode_packet(target, payload)?
                };
                Box::pin(writer.send(&wire)).await.map_err(tun_udp_error_to_io)?;
                Ok(())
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

    /// Closes the underlying UDP association or `UoT` stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if shutting down the underlying detour or `UoT` transport fails.
    pub async fn close(&mut self) -> io::Result<()> {
        match self {
            Self::Native { .. } => Ok(()),
            Self::DetourNative { writer, .. } => Box::pin(writer.close())
                .await
                .map_err(tun_udp_error_to_io),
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
                if let Some(mut maintenance) = ws_maintenance.take() {
                    let _ = maintenance.join_retirement().await;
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
#[cfg(feature = "tun-tcp")]
pub fn build_native_udp_pair(
    socket: LeasedUdpSocket,
    plan: &NativeShadowsocksOutboundPlan,
    target: Destination,
    reply_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
) -> io::Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter)> {
    let socket = Arc::new(socket);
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
            socket: Arc::clone(&socket),
            state: Arc::clone(&state),
            guard,
        },
        ShadowsocksUdpWriter::Native {
            socket,
            state,
            target,
        },
    ))
}

/// Builds a native UDP `(reader, writer)` pair layered over an upstream detour UDP tunnel.
///
/// # Errors
/// Returns an `io::Error` if client UDP crypto state initialization fails.
#[cfg(feature = "tun-tcp")]
pub fn build_detour_native_udp_pair(
    reader: crate::tun_udp_outbound::TunUdpReader,
    writer: crate::tun_udp_outbound::TunUdpWriter,
    permit: Option<crate::connection_budget::StreamPermit>,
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
    Ok((
        ShadowsocksUdpReader::DetourNative {
            reader: Box::new(reader),
            state: Arc::clone(&state),
            guard,
            _permit: Arc::clone(&permit),
        },
        ShadowsocksUdpWriter::DetourNative {
            writer: Box::new(writer),
            state,
            target,
            _permit: permit,
        },
    ))
}

/// Opens a fixed-target `sing-UoT` (v1 or v2) UDP pair over a Shadowsocks stream carrier.
///
/// # Errors
/// Returns `TunUdpError` if the plan uses native UDP, header transmission fails, the deadline
/// expires, cancellation fires, or admission commit fails.
#[cfg(feature = "tun-tcp")]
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
) -> Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter), crate::tun_udp_outbound::TunUdpError> {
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
/// Returns `TunUdpError` if the plan uses native UDP, address encoding or header transmission
/// fails, the deadline expires, cancellation fires, or admission commit fails.
#[cfg(feature = "tun-tcp")]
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
) -> Result<(ShadowsocksUdpReader, ShadowsocksUdpWriter), crate::tun_udp_outbound::TunUdpError> {
    use crate::tun_udp_outbound::TunUdpError;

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
        ShadowsocksUdpEncoding::Native => return Err(TunUdpError::Unsupported),
    };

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
            return Err(TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled));
        }
        () = tokio::time::sleep_until(deadline.into()) => {
            return Err(TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded));
        }
        res = connect => res?,
    };
    admission.commit().map_err(|err| {
        TunUdpError::Platform(crate::PlatformNetworkError::NetworkAdmission(err))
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
        ShadowsocksUdpEncoding::Native => return Err(TunUdpError::Unsupported),
    })
}
