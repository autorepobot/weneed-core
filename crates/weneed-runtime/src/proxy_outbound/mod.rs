// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native `http` (`h1`/`h2`) and `socks` (`4`/`4a`/`5`, native UDP + `sing-UoTv1`/`sing-UoTv2`)
//! outbound endpoints sharing the physical TCP, TLS/REALITY, and path-lease boundary.
use crate::dial_detour::PlatformNetworkDetourExt as _;

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::{Buf, Bytes};
use weneed_config_adapter::{
    AddressPlan, DirectDialSources, OutboundHandlerPlan, RealityPlan, SendThroughAddressPlan,
    StreamNetwork, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DnsResolverId, DomainName, Host, ResolveError,
};

use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamingRelayReport,
};
use crate::reality_client::RealityClientConnector;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(unix)]
use crate::unix_outbound::UnixDialBuffers;
use crate::vless_raw_io::{RawIo, RawReader, RawWriter, VlessRawUploadEnd, observed};
#[cfg(unix)]
use crate::vless_raw_native::connect_unix_transport_with_ctx;
use crate::vless_raw_native::{
    PreparedTlsClient, RawTransportDialContext, TlsHandshakeContext, VlessRawPrepareError,
    connect_detour_resolved_target_transport_with_ctx,
    connect_reality_client_io_candidates_with_ctx,
};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, VlessRawSecurity,
};
use crate::{CoreVlessClientConfig, NetworkAuthority, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

const MAX_HTTP_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_H2_DATA_CHUNK: usize = 16 * 1024;
#[cfg(feature = "tun-tcp")]
const MAX_UDP_FRAME: usize = 65_535;
#[cfg(feature = "tun-tcp")]
const SING_UOT_V1_DOMAIN: &str = "sp.udp-over-tcp.arpa";
#[cfg(feature = "tun-tcp")]
const SING_UOT_V2_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

#[derive(Clone)]
enum ProxyPhysicalServer {
    Resolver(crate::server_resolution::ServerEndpointResolver),
    #[cfg(unix)]
    Unix(Box<str>),
}

struct ProxyPhysicalServerInit<'a> {
    endpoint: &'a weneed_config_adapter::OutboundServerEndpointPlan,
    dial_options: &'a weneed_config_adapter::OutboundDialOptions,
    named_resolver: Option<DnsResolverId>,
    backend: Option<ServerResolutionBackend>,
    selector: Arc<dyn AddressSelector>,
    authority: NetworkAuthority,
}

impl ProxyPhysicalServer {
    fn prepare(init: ProxyPhysicalServerInit<'_>) -> Result<Self, VlessRawPrepareError> {
        let ProxyPhysicalServerInit {
            endpoint,
            dial_options,
            named_resolver,
            backend,
            selector,
            authority,
        } = init;
        let (address, port, discovery) = match endpoint {
            weneed_config_adapter::OutboundServerEndpointPlan::Tcp { address, port, discovery } => {
                (address, *port, discovery.as_ref())
            }
            #[cfg(unix)]
            weneed_config_adapter::OutboundServerEndpointPlan::Unix { path, .. } => {
                return Ok(Self::Unix(path.clone()));
            }
            #[cfg(not(unix))]
            weneed_config_adapter::OutboundServerEndpointPlan::Unix { .. } => {
                return Err(VlessRawPrepareError::Unsupported(
                    "proxy server.unixPath requires Unix",
                ));
            }
        };
        let pass_domain_to_detour =
            dial_options.detour.is_some() && !dial_options.has_explicit_domain_resolver;
        if let AddressPlan::Domain(domain) = address {
            DomainName::new(domain.clone()).map_err(|_| {
                VlessRawPrepareError::Configuration("invalid proxy server domain")
            })?;
        }
        let needs_backend = discovery.is_some()
            || (matches!(address, AddressPlan::Domain(_)) && !pass_domain_to_detour);
        if needs_backend && backend.is_none() {
            return Err(VlessRawPrepareError::Configuration(
                "scoped physical resolver backend required",
            ));
        }
        Ok(Self::Resolver(
            crate::server_resolution::ServerEndpointResolver::new(
                address.clone(),
                port,
                discovery.cloned(),
                named_resolver,
                pass_domain_to_detour,
                true,
                dial_options.ip_strategy,
                backend,
                selector,
                authority,
            ),
        ))
    }

    async fn resolve_target(
        &self,
        platform: &PlatformNetwork,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<crate::server_resolution::ResolvedServerTarget, VlessRawFailure> {
        if cancel.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
        }
        let _ = platform
            .network_authority()
            .begin_candidate_scoped(expected_scope)
            .map_err(|error| {
                VlessRawFailure::new(
                    Phase::Connect,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                )
            })?;
        match self {
            #[cfg(unix)]
            Self::Unix(_) => Err(VlessRawFailure::new(Phase::Connect, Kind::Internal)),
            Self::Resolver(resolver) => resolver
                .resolve_target(deadline, cancel, expected_scope)
                .await
                .map_err(map_server_dispatch_error),
        }
    }
}

struct TargetDialMeta {
    effective_control_target: Option<Host>,
    locked_detour_member: Option<usize>,
}

struct Socks5BoundAddr {
    host: Host,
    port: u16,
}

fn map_server_dispatch_error(error: crate::TcpDispatchError) -> VlessRawFailure {
    match error {
        crate::TcpDispatchError::Cancelled => VlessRawFailure::new(Phase::Connect, Kind::Cancelled),
        crate::TcpDispatchError::DeadlineExceeded => {
            VlessRawFailure::new(Phase::Connect, Kind::Deadline)
        }
        crate::TcpDispatchError::Platform(err) => {
            VlessRawFailure::new(Phase::Connect, Kind::Platform(err))
        }
        crate::TcpDispatchError::InvalidDestination => {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::InvalidInput))
        }
        crate::TcpDispatchError::DnsNoAddress | crate::TcpDispatchError::DnsFailure => {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
        }
        _ => VlessRawFailure::new(Phase::Connect, Kind::Internal),
    }
}

fn map_resolve_failure(
    err: &ResolveError,
    authority: &NetworkAuthority,
    scope: crate::ResolverScope,
) -> VlessRawFailure {
    if let Err(adm) = authority.publish_resolution(scope, ()) {
        return VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(adm)),
        );
    }
    match err {
        ResolveError::Cancelled => VlessRawFailure::new(Phase::Connect, Kind::Cancelled),
        _ => VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable)),
    }
}

#[derive(Clone)]
enum OuterTransportSecurity {
    Plain,
    Tls(Box<PreparedTlsClient>),
    Reality(Arc<RealityClientConnector>),
}

struct ProxyTargetDial<'a> {
    server_plan: &'a ProxyPhysicalServer,
    platform: &'a PlatformNetwork,
    legacy_source: Option<IpAddr>,
    dial_sources: DirectDialSources,
    #[cfg(unix)]
    unix_buffers: UnixDialBuffers,
    scope: Option<crate::ResolverScope>,
    deadline: Instant,
    cancel: &'a CancellationToken,
    facts: &'a Arc<RawSessionFacts>,
    counters: &'a Arc<RawCounters>,
}

impl OuterTransportSecurity {
    const fn raw_security(&self) -> VlessRawSecurity {
        match self {
            Self::Plain => VlessRawSecurity::Plain,
            Self::Tls(_) => VlessRawSecurity::Tls,
            Self::Reality(_) => VlessRawSecurity::Reality,
        }
    }

    fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: &PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        reality_alpn: &'static [&'static [u8]],
    ) -> Result<(Self, PlatformNetworkPurpose), VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("proxy outbound mux"));
        }
        if let Some(stream) = outbound.stream()
            && (stream.network() != StreamNetwork::Tcp
                || stream.address().is_some()
                || stream.port().is_some())
        {
            return Err(unsupported("proxy outbound requires raw TCP stream"));
        }
        let sec = match outbound
            .stream()
            .map(weneed_config_adapter::StreamPlan::security)
        {
            None | Some(StreamSecurityPlan::None) => Self::Plain,
            Some(StreamSecurityPlan::Tls(plan)) => {
                let raw = plan
                    .raw_client()
                    .ok_or(unsupported("proxy TLS outbound requires client configuration"))?;
                Self::Tls(Box::new(PreparedTlsClient::prepare(raw)?))
            }
            Some(StreamSecurityPlan::Reality(RealityPlan::Client(plan))) => {
                let client = client.ok_or(VlessRawPrepareError::Configuration(
                    "Reality client dependencies required",
                ))?;
                let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
                    plan,
                    client.client_version(),
                    Arc::clone(client.crypto_provider()),
                    Arc::clone(client.fallback_verifier()),
                    client.reality_deadlines(),
                    platform.clone(),
                    reality_alpn,
                )
                .map_err(|_| VlessRawPrepareError::Configuration("invalid Reality client plan"))?;
                Self::Reality(Arc::new(connector))
            }
            Some(_) => {
                return Err(unsupported(
                    "proxy outbound supports only none, tls, or reality security",
                ));
            }
        };
        let purpose = match sec {
            Self::Plain | Self::Tls(_) => PlatformNetworkPurpose::VlessRawTcp,
            Self::Reality(_) => PlatformNetworkPurpose::RealityTcp,
        };
        Ok((sec, purpose))
    }

    fn validate_tcp_purpose(
        platform: &PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        is_unix: bool,
    ) -> Result<(), VlessRawPrepareError> {
        if !is_unix {
            platform
                .validate_coverage(&[purpose])
                .map_err(VlessRawPrepareError::Platform)?;
        }
        Ok(())
    }

    fn transport_connectors(
        &self,
    ) -> (Option<&RealityClientConnector>, Option<&PreparedTlsClient>) {
        match self {
            Self::Plain => (None, None),
            Self::Tls(tls) => (None, Some(tls.as_ref())),
            Self::Reality(connector) => (Some(connector.as_ref()), None),
        }
    }

    async fn connect_target(
        &self,
        dial: &ProxyTargetDial<'_>,
    ) -> Result<(RawIo, TargetDialMeta, Option<crate::ResolverScope>), VlessRawFailure> {
        let make_ctx = |scope| RawTransportDialContext {
            platform: dial.platform,
            scope,
            deadline: dial.deadline,
            cancel: dial.cancel,
            facts: dial.facts,
            counters: dial.counters,
        };
        #[cfg(unix)]
        if let ProxyPhysicalServer::Unix(path) = dial.server_plan {
            dial.facts
                .update(|state| state.security = Some(self.raw_security()));
            let (reality, tls) = self.transport_connectors();
            let io = connect_unix_transport_with_ctx(
                path,
                dial.unix_buffers,
                make_ctx(dial.scope),
                reality,
                tls,
            )
            .await?;
            return Ok((
                io,
                TargetDialMeta {
                    effective_control_target: None,
                    locked_detour_member: None,
                },
                dial.scope,
            ));
        }
        let target = dial
            .server_plan
            .resolve_target(dial.platform, dial.deadline, dial.cancel, dial.scope)
            .await?;
        let resolved_scope = target.scope();
        if dial.platform.detour_dialer().is_some() {
            dial.facts
                .update(|state| state.security = Some(self.raw_security()));
            let (reality, tls) = self.transport_connectors();
            let (io, locked_member, winning_host) =
                connect_detour_resolved_target_transport_with_ctx(
                    &target,
                    make_ctx(resolved_scope),
                    reality,
                    tls,
                )
                .await?;
            return Ok((
                io,
                TargetDialMeta {
                    effective_control_target: Some(winning_host),
                    locked_detour_member: Some(locked_member),
                },
                resolved_scope,
            ));
        }
        let crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. } = target
        else {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
        };
        let mut paired = Vec::with_capacity(candidates.len());
        for &cand in &*candidates {
            if let Ok(source) = select_dial_source(dial.legacy_source, dial.dial_sources, cand) {
                paired.push((cand, source));
            }
        }
        if paired.is_empty() {
            // Preserve the exact family mismatch error from the primary candidate.
            if let Some(&first) = candidates.first() {
                let _ = select_dial_source(dial.legacy_source, dial.dial_sources, first)?;
            }
            return Err(VlessRawFailure::new(
                Phase::Connect,
                Kind::Io(io::ErrorKind::AddrNotAvailable),
            ));
        }
        let (io, peer) = self
            .connect_candidates(dial, &paired, resolved_scope)
            .await?;
        Ok((
            io,
            TargetDialMeta {
                effective_control_target: Some(Host::Ip(peer.ip().to_canonical())),
                locked_detour_member: None,
            },
            resolved_scope,
        ))
    }

    async fn connect_candidates(
        &self,
        dial: &ProxyTargetDial<'_>,
        candidates: &[(SocketAddr, Option<IpAddr>)],
        scope: Option<crate::ResolverScope>,
    ) -> Result<(RawIo, SocketAddr), VlessRawFailure> {
        let Some(&(fallback_peer, _)) = candidates.first() else {
            return Err(VlessRawFailure::new(
                Phase::Connect,
                Kind::Io(io::ErrorKind::AddrNotAvailable),
            ));
        };
        dial.facts
            .update(|state| state.security = Some(self.raw_security()));
        match self {
            Self::Plain => {
                let anti_dpi = dial.platform.effective_tcp_anti_dpi(false, None, None);
                let (socket, lease, reservation) =
                    crate::raw_native::connect_plain_tcp_platform_candidates(
                        dial.platform,
                        PlatformNetworkPurpose::VlessRawTcp,
                        candidates,
                        dial.deadline,
                        scope,
                        dial.cancel,
                        dial.facts,
                        anti_dpi.is_some(),
                    )
                    .await?;
                let peer = socket
                    .peer_addr()
                    .map_or(fallback_peer, |a| SocketAddr::new(a.ip().to_canonical(), a.port()));
                dial.facts
                    .update(|s| s.tcp_or_tls_ready_at = s.tcp_connected_at);
                Ok((
                    RawIo::with_tcp_socket(
                        RawIo::from_platform_tcp(socket, anti_dpi),
                        lease,
                        reservation,
                    ),
                    peer,
                ))
            }
            Self::Tls(tls) => {
                let (io, lease, reservation, peer) = tls
                    .connect_and_authenticate_candidates_with_ctx(
                        dial.platform,
                        PlatformNetworkPurpose::VlessRawTcp,
                        candidates,
                        scope,
                        TlsHandshakeContext {
                            deadline: dial.deadline,
                            cancel: dial.cancel,
                            facts: dial.facts,
                            counters: dial.counters,
                        },
                    )
                    .await?;
                Ok((RawIo::with_tcp_socket(io, lease, reservation), peer))
            }
            Self::Reality(connector) => {
                let io = connect_reality_client_io_candidates_with_ctx(
                    connector,
                    candidates,
                    RawTransportDialContext {
                        platform: dial.platform,
                        scope,
                        deadline: dial.deadline,
                        cancel: dial.cancel,
                        facts: dial.facts,
                        counters: dial.counters,
                    },
                )
                .await?;
                Ok((io, fallback_peer))
            }
        }
    }
}

fn prepare_legacy_source(outbound: &OutboundHandlerPlan) -> Result<Option<IpAddr>, VlessRawPrepareError> {
    match outbound.send_through() {
        None => Ok(None),
        Some(st) if st.prefix().is_some() => {
            Err(VlessRawPrepareError::Unsupported("sendThrough prefix"))
        }
        Some(st) => match st.address() {
            SendThroughAddressPlan::Ip(ip) => Ok(Some(ip.to_canonical())),
            _ => Err(VlessRawPrepareError::Unsupported(
                "sendThrough must be an IP literal",
            )),
        },
    }
}

fn select_dial_source(
    legacy_source: Option<IpAddr>,
    dial_sources: DirectDialSources,
    server: SocketAddr,
) -> Result<Option<IpAddr>, VlessRawFailure> {
    let source = legacy_source.or_else(|| dial_sources.for_address(server.ip()));
    if let Some(src) = source
        && src.is_ipv4() != server.is_ipv4()
    {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::AddrNotAvailable),
        ));
    }
    Ok(source)
}

pub(crate) struct H2DriverHandle {
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    closed: Arc<AtomicBool>,
}

impl H2DriverHandle {
    fn spawn<F>(fut: F) -> Arc<Self>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let closed = Arc::new(AtomicBool::new(false));
        let closed_flag = Arc::clone(&closed);
        let handle = tokio::spawn(async move {
            fut.await;
            closed_flag.store(true, Ordering::Release);
        });
        Arc::new(Self {
            task: Mutex::new(Some(handle)),
            closed,
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) async fn shutdown(&self) {
        let handle = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for H2DriverHandle {
    fn drop(&mut self) {
        if let Some(h) = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            h.abort();
        }
    }
}

pub(crate) struct ProxyUploadReady {
    pub(crate) reader: ProxyStreamReader,
    pub(crate) writer: ProxyStreamWriter,
    network_lease_id: Option<u64>,
}

impl ProxyUploadReady {
    pub(crate) const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }
}

pub(crate) struct ProxyRawReader {
    inner: RawReader,
    prefix: Bytes,
    facts: Arc<RawSessionFacts>,
}

pub(crate) struct ProxyH2Reader {
    recv: h2::RecvStream,
    current: Bytes,
    recv_closed: bool,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    _driver: Arc<H2DriverHandle>,
}

pub(crate) enum ProxyStreamReader {
    Raw(Box<ProxyRawReader>),
    H2(Box<ProxyH2Reader>),
}

pub(crate) struct ProxyH2Writer {
    send: Option<h2::SendStream<Bytes>>,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    finished_upload: Option<VlessRawUploadEnd>,
    closed: bool,
    _driver: Arc<H2DriverHandle>,
}

pub(crate) enum ProxyStreamWriter {
    Raw(Box<RawWriter>),
    H2(Box<ProxyH2Writer>),
}

impl NativeSocksRead for ProxyStreamReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Raw(raw) => {
                if !raw.prefix.is_empty() {
                    let count = output.len().min(raw.prefix.len());
                    if let (Some(dst), Some(src)) =
                        (output.get_mut(..count), raw.prefix.get(..count))
                    {
                        dst.copy_from_slice(src);
                    }
                    raw.prefix.advance(count);
                    raw.facts.update(|s| s.payload_read_bytes += count as u64);
                    return Ok(count);
                }
                raw.inner.read(output).await
            }
            Self::H2(h2_reader) => {
                loop {
                    if !h2_reader.current.is_empty() {
                        let count = output.len().min(h2_reader.current.len());
                        if let (Some(dst), Some(src)) =
                            (output.get_mut(..count), h2_reader.current.get(..count))
                        {
                            dst.copy_from_slice(src);
                        }
                        h2_reader.current.advance(count);
                        let _ = h2_reader.recv.flow_control().release_capacity(count);
                        h2_reader
                            .facts
                            .update(|s| s.payload_read_bytes += count as u64);
                        return Ok(count);
                    }
                    if h2_reader.recv_closed {
                        return Ok(0);
                    }
                    let next = observed(h2_reader.recv.data(), &h2_reader.counters.reads).await;
                    match next {
                        Some(Ok(chunk)) if chunk.is_empty() => {}
                        Some(Ok(chunk)) => h2_reader.current = chunk,
                        Some(Err(err)) => {
                            let io_err = h2_to_io_error(&err);
                            h2_reader
                                .facts
                                .fail(VlessRawFailure::io(Phase::Read, &io_err));
                            return Err(io_err);
                        }
                        None => {
                            h2_reader.recv_closed = true;
                            return Ok(0);
                        }
                    }
                }
            }
        }
    }
}

impl NativeSocksWrite for ProxyStreamWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Raw(writer) => writer.write(input).await,
            Self::H2(h2_writer) => {
                if input.is_empty() {
                    return Ok(0);
                }
                if h2_writer.facts.cancellation.is_cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if h2_writer.closed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let Some(send_stream) = h2_writer.send.as_mut() else {
                    return Err(io::ErrorKind::BrokenPipe.into());
                };
                if let Some(err) = send_stream.send_error() {
                    let io_err = h2_to_io_error(&err);
                    h2_writer
                        .facts
                        .fail(VlessRawFailure::io(Phase::Write, &io_err));
                    return Err(io_err);
                }
                let requested = input.len().min(MAX_H2_DATA_CHUNK);
                send_stream.reserve_capacity(requested);
                let cap = loop {
                    let existing = send_stream.capacity();
                    if existing > 0 {
                        break existing;
                    }
                    let wait = observed(
                        poll_fn(|cx| send_stream.poll_capacity(cx)),
                        &h2_writer.counters.writes,
                    );
                    tokio::pin!(wait);
                    let res = tokio::select! {
                        biased;
                        () = h2_writer.facts.cancellation.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                        res = &mut wait => res,
                    };
                    match res {
                        Some(Ok(c)) if c > 0 => break c,
                        Some(Ok(_)) => {}
                        Some(Err(err)) => {
                            let io_err = h2_to_io_error(&err);
                            h2_writer
                                .facts
                                .fail(VlessRawFailure::io(Phase::Write, &io_err));
                            return Err(io_err);
                        }
                        None => return Err(io::ErrorKind::BrokenPipe.into()),
                    }
                };
                let n = cap.min(requested);
                let Some(slice) = input.get(..n) else {
                    return Err(io::ErrorKind::InvalidInput.into());
                };
                h2_writer
                    .facts
                    .update(|s| s.payload_write_uncertain_bytes = Some(n));
                match send_stream.send_data(Bytes::copy_from_slice(slice), false) {
                    Ok(()) => {
                        h2_writer.facts.update(|s| {
                            s.payload_write_accepted_bytes += n as u64;
                            s.payload_write_uncertain_bytes = None;
                            if s.first_payload_write_at.is_none() {
                                s.first_payload_write_at = Some(Instant::now());
                            }
                        });
                        Ok(n)
                    }
                    Err(err) => {
                        let io_err = h2_to_io_error(&err);
                        h2_writer
                            .facts
                            .fail(VlessRawFailure::io(Phase::Write, &io_err));
                        Err(io_err)
                    }
                }
            }
        }
    }


    async fn close_session(&mut self) -> io::Result<()> {
        match self {
            Self::Raw(writer) => writer.close_session().await,
            Self::H2(h2_writer) => {
                if h2_writer.closed {
                    return Ok(());
                }
                h2_writer.closed = true;
                if let Some(mut send_stream) = h2_writer.send.take() {
                    if h2_writer.finished_upload.is_none() && send_stream.send_error().is_none() {
                        let _ = send_stream.send_data(Bytes::new(), true);
                    }
                    let at = Instant::now();
                    h2_writer.facts.update(|s| {
                        s.write_shutdown_at.get_or_insert(at);
                    });
                    h2_writer
                        .finished_upload
                        .get_or_insert(VlessRawUploadEnd::TcpWriteShutdown { at });
                }
                Ok(())
            }
        }
    }

    fn abort_session(&self) {
        match self {
            Self::Raw(writer) => writer.abort_session(),
            Self::H2(h2_writer) => {
                h2_writer.facts.cancellation.cancel();
            }
        }
    }
}

impl NativeStreamingWrite for ProxyStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    fn whole_connection_close(&self) -> bool {
        match self {
            Self::Raw(writer) => writer.whole_connection_close(),
            Self::H2(_) => false,
        }
    }

    fn response_end_stops_upload(&self) -> bool {
        false
    }

    async fn finish_upload(&mut self) -> io::Result<VlessRawUploadEnd> {
        match self {
            Self::Raw(writer) => writer.finish_upload().await,
            Self::H2(h2_writer) => {
                if let Some(obs) = h2_writer.finished_upload {
                    return Ok(obs);
                }
                if let Some(send_stream) = h2_writer.send.as_mut() {
                    if send_stream.send_error().is_none() {
                        let res = send_stream.send_data(Bytes::new(), true);
                        if let Err(err) = res {
                            let io_err = h2_to_io_error(&err);
                            h2_writer
                                .facts
                                .fail(VlessRawFailure::io(Phase::Shutdown, &io_err));
                            return Err(io_err);
                        }
                    }
                    let _state = observed(
                        poll_fn(|cx| send_stream.poll_send_drain(cx)),
                        &h2_writer.counters.shutdowns,
                    )
                    .await;
                }
                let at = Instant::now();
                h2_writer.facts.update(|s| s.write_shutdown_at = Some(at));
                let obs = VlessRawUploadEnd::TcpWriteShutdown { at };
                h2_writer.finished_upload = Some(obs);
                Ok(obs)
            }
        }
    }
}

impl CaptureNativeWrite<ProxyStreamWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &ProxyStreamWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        match writer {
            ProxyStreamWriter::Raw(inner) => self.capture_write(inner.as_ref(), admitted_at),
            ProxyStreamWriter::H2(h2_writer) => {
                self.capture_writer_facts(&h2_writer.facts, admitted_at)
            }
        }
    }
}

impl StreamingRelayReport<ProxyStreamWriter> for AsyncRawSocksSessionReport {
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

fn h2_to_io_error(err: &h2::Error) -> io::Error {
    if let Some(io_err) = err.get_io() {
        io::Error::new(io_err.kind(), io_err.to_string())
    } else if err.is_reset() {
        io::Error::new(io::ErrorKind::ConnectionReset, err.to_string())
    } else {
        io::Error::other(err.to_string())
    }
}

fn format_target_authority(target: &Destination) -> String {
    match target.host() {
        Host::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", target.port()),
        Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", target.port()),
        Host::Domain(domain) => format!("{}:{}", domain.as_str(), target.port()),
    }
}

mod http_outbound;
mod socks_outbound;
mod socks_udp;

pub(crate) use http_outbound::HttpOutboundEndpoint;
pub(crate) use socks_outbound::SocksOutboundEndpoint;
pub(crate) use socks_udp::map_proxy_failure_to_dispatch;
#[cfg(feature = "tun-tcp")]
pub(crate) use socks_udp::{SocksUdpConnectionKind, SocksUdpReader, SocksUdpWriter};

#[cfg(all(test, feature = "tun-tcp"))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn socks5_udp_associate_substitutes_wildcard_bnd_addr_with_control_target() {
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_port = tcp_listener.local_addr().unwrap().port();
        let udp_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_relay.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            let (mut ctrl, _) = tcp_listener.accept().await.unwrap();
            let mut greeting = [0_u8; 3];
            ctrl.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            ctrl.write_all(&[0x05, 0x00]).await.unwrap();

            let mut assoc_req = [0_u8; 10];
            ctrl.read_exact(&mut assoc_req).await.unwrap();
            assert_eq!(assoc_req[0..4], [0x05, 0x03, 0x00, 0x01]);
            // Reply with wildcard 0.0.0.0 BND.ADDR and real UDP relay port.
            let [port_hi, port_lo] = udp_port.to_be_bytes();
            let reply = [
                0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, port_hi, port_lo,
            ];
            ctrl.write_all(&reply).await.unwrap();

            let mut pkt = [0_u8; 128];
            let (n, peer) = udp_relay.recv_from(&mut pkt).await.unwrap();
            let expected_hdr = [0x00, 0x00, 0x00, 0x01, 198, 51, 100, 10, 0x00, 0x35];
            assert_eq!(&pkt[..10], &expected_hdr);
            assert_eq!(&pkt[10..n], b"ping");

            let mut resp = Vec::from(expected_hdr);
            resp.extend_from_slice(b"pong");
            udp_relay.send_to(&resp, peer).await.unwrap();

            let mut eof_buf = [0_u8; 1];
            drop(ctrl.read(&mut eof_buf).await);
        });

        let plan = weneed_config_adapter::parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "in",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1080}},
                    "settings": {{"udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "socks-out",
                    "protocol": "socks",
                    "server": {{"address": "127.0.0.1", "port": {ctrl_port}}},
                    "settings": {{"version": "5", "udpRelay": true}}
                }}],
                "route": {{"final": "socks-out"}}
            }}"#
        ))
        .unwrap();

        let platform = PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let endpoint = SocksOutboundEndpoint::prepare(
            &plan.outbounds()[0],
            platform,
            None,
            Arc::new(RawCounters::default()),
            None,
            Arc::new(weneed_routing_core::FirstAddress),
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let deadline = Instant::now() + std::time::Duration::from_secs(3);
        let dest = Destination::new(
            weneed_routing_core::Network::Udp,
            Host::Ip("198.51.100.10".parse().unwrap()),
            53,
        );
        let conn = endpoint
            .open_udp_with_mode(&dest, false, deadline, &cancel, None)
            .await
            .unwrap();
        let (mut reader, mut writer) = conn.split();
        writer.send(b"ping").await.unwrap();
        let reply = reader.recv().await.unwrap();
        assert_eq!(reply, b"pong");

        drop((reader, writer));
        server_task.await.unwrap();
    }

    struct StaticRelayResolver(Vec<IpAddr>);
    impl weneed_routing_core::Resolver for StaticRelayResolver {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: weneed_routing_core::ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Ok(self.0.clone())
        }
    }

    struct FamilyRejectUdpPolicy {
        reject_v6_with: weneed_platform_net::PlatformPolicyError,
        udp_attempts: Arc<std::sync::Mutex<Vec<weneed_platform_net::PlatformAddressFamily>>>,
    }
    impl weneed_platform_net::PlatformSocketPolicy for FamilyRejectUdpPolicy {
        fn protect(
            &self,
            descriptor: weneed_platform_net::PlatformSocketDescriptor,
            _socket: weneed_platform_net::PlatformSocketRef<'_>,
        ) -> Result<(), weneed_platform_net::PlatformPolicyError> {
            if descriptor.kind() == weneed_platform_net::PlatformSocketKind::Udp {
                self.udp_attempts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(descriptor.family());
                if descriptor.family() == weneed_platform_net::PlatformAddressFamily::Ipv6 {
                    return Err(self.reject_v6_with);
                }
            }
            Ok(())
        }
    }

    struct DenyAllUdpPolicy {
        udp_attempts: Arc<std::sync::Mutex<usize>>,
    }
    impl weneed_platform_net::PlatformSocketPolicy for DenyAllUdpPolicy {
        fn protect(
            &self,
            descriptor: weneed_platform_net::PlatformSocketDescriptor,
            _socket: weneed_platform_net::PlatformSocketRef<'_>,
        ) -> Result<(), weneed_platform_net::PlatformPolicyError> {
            if descriptor.kind() == weneed_platform_net::PlatformSocketKind::Udp {
                let mut count = self
                    .udp_attempts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *count += 1;
                return Err(weneed_platform_net::PlatformPolicyError::Denied);
            }
            Ok(())
        }
    }

    fn socks5_udp_test_plan(ctrl_port: u16) -> weneed_config_adapter::CoreConfigPlan {
        weneed_config_adapter::parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "in",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1080}},
                    "settings": {{"udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "socks-out",
                    "protocol": "socks",
                    "server": {{"address": "127.0.0.1", "port": {ctrl_port}}},
                    "settings": {{"version": "5", "udpRelay": true}}
                }}],
                "route": {{"final": "socks-out"}}
            }}"#
        ))
        .expect("parse SOCKS5 test plan")
    }

    fn spawn_socks5_domain_relay_server(
        tcp_listener: tokio::net::TcpListener,
        udp_relay: tokio::net::UdpSocket,
        udp_port: u16,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (mut ctrl, _) = tcp_listener.accept().await.expect("accept SOCKS5 control");
            let mut greeting = [0_u8; 3];
            ctrl.read_exact(&mut greeting).await.expect("read greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            ctrl.write_all(&[0x05, 0x00]).await.expect("write auth choice");

            let mut assoc_req = [0_u8; 10];
            ctrl.read_exact(&mut assoc_req)
                .await
                .expect("read UDP ASSOCIATE request");
            assert_eq!(assoc_req[0..4], [0x05, 0x03, 0x00, 0x01]);
            // Reply with ATYP=0x03 domain BND.ADDR ("udp-relay.test") and real UDP relay port.
            let domain = b"udp-relay.test";
            let mut reply = Vec::with_capacity(7 + domain.len());
            reply.extend_from_slice(&[0x05, 0x00, 0x00, 0x03]);
            reply.push(u8::try_from(domain.len()).expect("domain fits u8"));
            reply.extend_from_slice(domain);
            reply.extend_from_slice(&udp_port.to_be_bytes());
            ctrl.write_all(&reply)
                .await
                .expect("write UDP ASSOCIATE domain reply");

            let mut pkt = [0_u8; 128];
            let (n, peer) = udp_relay
                .recv_from(&mut pkt)
                .await
                .expect("recv relayed UDP datagram");
            let expected_hdr = [0x00, 0x00, 0x00, 0x01, 198, 51, 100, 11, 0x00, 0x35];
            assert_eq!(&pkt[..10], &expected_hdr);
            assert_eq!(&pkt[10..n], b"domain-ping");

            let mut resp = Vec::from(expected_hdr);
            resp.extend_from_slice(b"domain-pong");
            udp_relay
                .send_to(&resp, peer)
                .await
                .expect("send UDP relay response");

            let mut eof_buf = [0_u8; 1];
            drop(ctrl.read(&mut eof_buf).await);
        })
    }

    #[tokio::test]
    async fn socks5_udp_associate_domain_relay_interleaves_caps_and_skips_local_unreachable() {
        use weneed_platform_net::{PlatformAddressFamily, PlatformPolicyError};

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind SOCKS5 TCP listener");
        let ctrl_port = tcp_listener.local_addr().expect("ctrl local addr").port();
        let udp_relay = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind SOCKS5 UDP relay");
        let udp_port = udp_relay.local_addr().expect("udp local addr").port();
        let server_task = spawn_socks5_domain_relay_server(tcp_listener, udp_relay, udp_port);

        let v6_1: IpAddr = "2001:db8::1".parse().expect("valid v6");
        let v6_2: IpAddr = "2001:db8::2".parse().expect("valid v6");
        let v6_3: IpAddr = "2001:db8::3".parse().expect("valid v6");
        let live_v4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let v4_2: IpAddr = "192.0.2.2".parse().expect("valid v4");
        let v4_3: IpAddr = "192.0.2.3".parse().expect("valid v4");

        let plan = socks5_udp_test_plan(ctrl_port);
        let udp_attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let platform = PlatformNetwork::new(
            Arc::new(FamilyRejectUdpPolicy {
                reject_v6_with: PlatformPolicyError::SourceAddressUnavailable,
                udp_attempts: Arc::clone(&udp_attempts),
            }),
            crate::PlatformNetworkCoverage::all(),
        );
        let backend = ServerResolutionBackend::legacy(Arc::new(StaticRelayResolver(vec![
            v6_1, v6_2, v6_3, live_v4, v4_2, v4_3,
        ])));
        let endpoint = SocksOutboundEndpoint::prepare(
            &plan.outbounds()[0],
            platform,
            None,
            Arc::new(RawCounters::default()),
            Some(backend),
            Arc::new(weneed_routing_core::FirstAddress),
        )
        .expect("prepare SOCKS5 outbound endpoint");

        let cancel = CancellationToken::new();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let relay_domain = DomainName::new("udp-relay.test").expect("valid relay domain");
        let resolved_candidates = endpoint
            .resolve_udp_relay_domain(&relay_domain, udp_port, deadline, &cancel, None)
            .await
            .expect("resolve domain relay candidates");
        assert_eq!(
            resolved_candidates,
            vec![
                SocketAddr::new(v6_1, udp_port),
                SocketAddr::new(live_v4, udp_port),
                SocketAddr::new(v6_2, udp_port),
                SocketAddr::new(v4_2, udp_port),
            ],
            "domain relay resolution must interleave IPv6/IPv4 and cap at 4 candidates"
        );

        let dest = Destination::new(
            weneed_routing_core::Network::Udp,
            Host::Ip("198.51.100.11".parse().expect("valid dest IP")),
            53,
        );
        let conn = endpoint
            .open_udp_with_mode(&dest, false, deadline, &cancel, None)
            .await
            .expect("SOCKS5 UDP ASSOCIATE should skip unreachable v6 relay and use live v4");
        let (mut reader, mut writer) = conn.split();
        writer.send(b"domain-ping").await.expect("send UDP ping");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(3), reader.recv())
            .await
            .expect("receive UDP pong before timeout")
            .expect("recv UDP pong");
        assert_eq!(reply, b"domain-pong");

        let recorded = udp_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(
            recorded.ends_with(&[PlatformAddressFamily::Ipv4]),
            "expected IPv4 relay candidate to win after IPv6 skip: {recorded:?}"
        );
        assert!(
            recorded.len() <= 2,
            "must skip directly from first IPv6 candidate to interleaved IPv4 candidate: {recorded:?}"
        );

        drop((reader, writer));
        server_task.await.expect("join SOCKS5 server task");
    }

    #[tokio::test]
    async fn socks5_udp_associate_domain_relay_stops_on_hard_policy_denial() {
        use weneed_platform_net::PlatformPolicyError;

        let live_v4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let v4_2: IpAddr = "192.0.2.2".parse().expect("valid v4");
        let plan = socks5_udp_test_plan(1080);
        let denied_attempts = Arc::new(std::sync::Mutex::new(0usize));
        let denied_platform = PlatformNetwork::new(
            Arc::new(DenyAllUdpPolicy {
                udp_attempts: Arc::clone(&denied_attempts),
            }),
            crate::PlatformNetworkCoverage::all(),
        );
        let denied_endpoint = SocksOutboundEndpoint::prepare(
            &plan.outbounds()[0],
            denied_platform,
            None,
            Arc::new(RawCounters::default()),
            None,
            Arc::new(weneed_routing_core::FirstAddress),
        )
        .expect("prepare denied SOCKS5 endpoint");
        let denied_err = denied_endpoint
            .connect_udp_relay_candidates(
                &[SocketAddr::new(live_v4, 5353), SocketAddr::new(v4_2, 5353)],
                Instant::now() + std::time::Duration::from_secs(5),
                &CancellationToken::new(),
                None,
            )
            .expect_err("hard policy Denied must not advance to second relay candidate");
        assert_eq!(
            denied_err,
            crate::tun_udp_outbound::TunUdpError::Platform(PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            }),
            "expected exact PolicyDenied::Denied on hard policy denial"
        );
        assert_eq!(
            *denied_attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            1,
            "hard policy denial must stop after the first relay candidate"
        );
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end G-09 test verifies live loopback HTTP/2 TLS proxy pool eviction on CA hot-reload and NTP expiry"
    )]
    async fn http2_proxy_pool_evicts_stale_tls_connection_on_gen_bump_and_expiry() {
        use base64ct::{Base64, Encoding};
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, date_time_ymd};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "weneed-g09-h2-proxy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_file = dir.join("ca.pem");

        let make_ca_and_leaf = |cn: &str| {
            let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca.not_before = date_time_ymd(2020, 1, 1);
            ca.not_after = date_time_ymd(2050, 1, 1);
            ca.distinguished_name.push(rcgen::DnType::CommonName, cn);
            let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
            let ca_pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                Base64::encode_string(issuer.der().as_ref())
            );
            let mut leaf = CertificateParams::new(vec!["h2proxy.g09.test".to_owned()]).unwrap();
            leaf.not_before = date_time_ymd(2020, 1, 1);
            leaf.not_after = date_time_ymd(2040, 12, 31);
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
            (
                ca_pem,
                leaf_cert.der().clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
        };

        let (ca1_pem, leaf1_der, leaf1_key) = make_ca_and_leaf("H2-Proxy-CA1");
        let (ca2_pem, _, _) = make_ca_and_leaf("H2-Proxy-CA2");
        std::fs::write(&ca_file, &ca1_pem).unwrap();

        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf1_der], leaf1_key)
        .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let hs_srv = Arc::clone(&handshakes);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let cfg = Arc::clone(&srv_cfg);
                let hs = Arc::clone(&hs_srv);
                tokio::spawn(async move {
                    let mut tls = weneed_protocols::reality_async::RustlsAsyncStream::from_server(
                        tcp,
                        rustls::ServerConnection::new(cfg).unwrap(),
                    );
                    if tls.complete_server_handshake().await.is_err() {
                        return;
                    }
                    hs.fetch_add(1, Ordering::AcqRel);
                    let Ok(mut h2) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = h2.accept().await {
                        let mut recv = req.into_body();
                        if let Ok(mut send) = respond.send_response(
                            http::Response::builder().status(200).body(()).unwrap(),
                            false,
                        ) {
                            tokio::spawn(async move {
                                if let Some(Ok(data)) = recv.data().await {
                                    let _ = recv.flow_control().release_capacity(data.len());
                                    let _ = send.send_data(data, true);
                                }
                            });
                        }
                    }
                });
            }
        });

        let cfg = format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "trust": {{
                        "store": "none",
                        "caCertFiles": ["{ca}"],
                        "autoReload": true
                    }}
                }},
                "inbound": [{{
                    "tag": "in",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1081}},
                    "settings": {{"udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "h2-out",
                    "protocol": "http",
                    "server": {{"address": "127.0.0.1", "port": {port}}},
                    "settings": {{"httpVersion": "h2"}},
                    "security": {{"type": "tls", "settings": {{"serverName": "h2proxy.g09.test", "alpn": ["h2"]}}}}
                }}],
                "route": {{"final": "h2-out"}}
            }}"#,
            ca = ca_file.to_string_lossy().replace('\\', "\\\\"),
        );
        let plan = weneed_config_adapter::parse_native_config_json(&cfg).unwrap();
        let registry = weneed_tls_certs::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
        let target_2030_ms: i64 = 1_893_456_000_000;
        let offset_2030 = target_2030_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        registry.ntp_clock().apply_sample(offset_2030, target_2030_ms, 5);

        let platform = PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let endpoint = {
            let _scope = weneed_tls_certs::live_reload::enter_prepare_scope(&registry);
            HttpOutboundEndpoint::prepare(
                &plan.outbounds()[0],
                platform,
                None,
                Arc::new(RawCounters::default()),
                None,
                Arc::new(weneed_routing_core::FirstAddress),
            )
            .unwrap()
        };

        let dest = Destination::new(
            weneed_routing_core::Network::Tcp,
            Host::Ip("198.51.100.20".parse().unwrap()),
            80,
        );
        let cancel = CancellationToken::new();
        let deadline = || Instant::now() + std::time::Duration::from_secs(3);

        // Positive: 2 consecutive H2 CONNECT tunnels reuse the same pooled TLS H2 connection (1 handshake).
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            let mut pair = endpoint
                .begin_h2_pooled(&dest, deadline(), &cancel, Arc::new(RawSessionFacts::new()), None)
                .await
                .unwrap();
            let written = NativeSocksWrite::write(&mut pair.writer, payload).await.unwrap();
            assert_eq!(written, payload.len());
            let mut buf = vec![0_u8; payload.len()];
            let n = NativeSocksRead::read(&mut pair.reader, &mut buf).await.unwrap();
            assert_eq!(&buf[..n], payload);
        }
        assert_eq!(handshakes.load(Ordering::Acquire), 1);

        // Negative 1: hot-reload CA1 -> CA2 -> pooled H2 connection evicted & fresh dial fails TLS!
        std::fs::write(&ca_file, &ca2_pem).unwrap();
        assert!(registry.poll_once() >= 1);
        let err = endpoint
            .begin_h2_pooled(&dest, deadline(), &cancel, Arc::new(RawSessionFacts::new()), None)
            .await;
        assert!(
            err.is_err(),
            "revoked CA must evict pooled HTTP/2 proxy connection and fail fresh TLS handshake"
        );

        // Positive 2: restore CA1 -> fresh H2 connection succeeds with handshakes == 2!
        std::fs::write(&ca_file, &ca1_pem).unwrap();
        assert!(registry.poll_once() >= 1);
        let mut pair = endpoint
            .begin_h2_pooled(&dest, deadline(), &cancel, Arc::new(RawSessionFacts::new()), None)
            .await
            .unwrap();
        let written = NativeSocksWrite::write(&mut pair.writer, b"three").await.unwrap();
        assert_eq!(written, 5);
        let mut buf = [0_u8; 5];
        let n = NativeSocksRead::read(&mut pair.reader, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"three");
        assert_eq!(handshakes.load(Ordering::Acquire), 2);

        // Negative 2: shift NTP clock past leaf 2040-12-31 notAfter -> evicts pooled H2 connection!
        let target_2045_ms: i64 = 2_381_116_800_000;
        let offset_2045 = target_2045_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        registry.ntp_clock().apply_sample(offset_2045, target_2045_ms, 5);
        let err_expired = endpoint
            .begin_h2_pooled(&dest, deadline(), &cancel, Arc::new(RawSessionFacts::new()), None)
            .await;
        assert!(
            err_expired.is_err(),
            "NTP past peer cert notAfter must evict pooled HTTP/2 proxy connection and fail TLS"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
