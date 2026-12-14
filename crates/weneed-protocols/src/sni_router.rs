// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native pre-TLS SNI demultiplexing router inbound (`protocol: "sniRouter"`).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, DirectTarget, NativeLogLevel, ProxyProtocolKind, SniRouterDest,
    SniRouterDestTarget, SniRouterInboundPlan, SniRouterTarget,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, DomainName, ResolveQuery};

use crate::connection_budget::StreamBudget;
use crate::direct_inbound::{PreparedDirectInbound, serve_direct_tcp_io};
use crate::http_proxy_inbound::{
    HttpView, InboundClientIo, accept_proxy_tls_with_context, serve_http_inbound_io,
    serve_mixed_inbound_session,
};
use crate::listener_socket::InboundStreamIo;
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::native_socks_relay::{SocksSessionContext, serve_native_socks_io};
use crate::native_socks_transport::{NativeFrontendReport, NativeSocksDispatcher};
use crate::proxy_protocol::{InboundEndpointContext, encode_proxy_protocol_header};
use crate::raw_native::connect_plain_tcp_candidates;
#[cfg(unix)]
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::PreparedServerTls;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::TunUdpDispatcher;
use crate::vless_raw_state::RawSessionFacts;
use crate::ws_resolution::ResolutionBlockingBridge;
use crate::{
    LogRuntime, PlatformNetwork, PlatformNetworkPurpose, SocksHandshakeIoError, SocksSessionError,
    SocksSessionPolicy, TcpDispatchError,
};

pub const MAX_HANDSHAKE_PAYLOAD_BYTES: usize = 16_384;
pub const MAX_TLS_RECORDS: usize = 16;
pub const MAX_WIRE_PREBUF_BYTES: usize = 16_464;
const SNIFF_INITIAL_CAP_BYTES: usize = 2048;

#[derive(Clone)]
pub enum RawInboundSecurity {
    None,
    Tls(PreparedServerTls, bool),
    Reality(Arc<crate::inbound_reality::InboundRealitySlot>),
}

#[derive(Clone)]
pub enum PreparedInboundSlot {
    Proxy {
        protocol: ProxyProtocolKind,
        security: RawInboundSecurity,
    },
    Direct(Arc<PreparedDirectInbound>),
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    ))]
    Redirect(Arc<dyn crate::hooks::TransparentInboundTarget>),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Tproxy(Arc<dyn crate::hooks::TransparentInboundTarget>),
    SniRouter,
    Vless(Arc<crate::vless_inbound_transports::PreparedVlessInbound>),
    #[cfg(feature = "transport-anytls")]
    AnyTls(Arc<crate::anytls_inbound::PreparedAnyTlsInbound>),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Arc<crate::hysteria2::PreparedHysteria2Inbound>),
    #[cfg(feature = "transport-tuic")]
    Tuic(Arc<crate::tuic::PreparedTuicInbound>),
    #[cfg(feature = "transport-hysteria2")]
    HysteriaRealm(Arc<crate::hysteria_realm::PreparedHysteriaRealmInbound>),
    Trojan(Arc<crate::trojan_inbound::PreparedTrojanInbound>),
    Vmess(Arc<crate::vmess_inbound::PreparedVmessInbound>),
    Shadowsocks(Arc<crate::shadowsocks_inbound::PreparedShadowsocksInbound>),
    VlessReverse,
}

#[derive(Clone)]
pub struct SniRouterServices {
    pub config: Arc<CoreConfigPlan>,
    pub platform: PlatformNetwork,
    pub resolution_backend: ServerResolutionBackend,
    pub selector: Arc<dyn AddressSelector>,
    pub log_runtime: Arc<LogRuntime>,
    pub slots: Arc<[PreparedInboundSlot]>,
    pub dns_slots: Arc<[Arc<crate::dns_inbound::PreparedDnsSniTarget>]>,
    pub portal_registry: Arc<crate::vless_reverse::PortalRegistry>,
    #[cfg(feature = "tun-tcp")]
    pub udp_dispatcher: Option<Arc<dyn TunUdpDispatcher>>,
    pub tcp_dispatcher: Arc<dyn NativeSocksDispatcher<Session = RawUploadReady>>,
    pub registry: Arc<crate::vless_raw_state::RawRegistry>,
    pub stats: Arc<crate::stats_runtime::StatsCollector>,
    pub outbound_tags: Arc<[Box<str>]>,
    pub establishment_timeout: std::time::Duration,
    pub max_streams_per_connection: u32,
    pub xudp_global: Arc<crate::outbound_mux_pool::XudpMigrationTable>,
    pub resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    pub inbound_budgets: Arc<[Arc<crate::connection_budget::ConnectionBudget>]>,
}

pub struct HandshakeDropGuard<'a, O: AsyncSocksSessionObserver + ?Sized>(pub &'a O);

pub type DynHandshakeDropGuard<'a> = HandshakeDropGuard<'a, dyn AsyncSocksSessionObserver + 'a>;

impl<'a, O: AsyncSocksSessionObserver + ?Sized> HandshakeDropGuard<'a, O> {
    #[must_use]
    pub fn into_dyn(self) -> DynHandshakeDropGuard<'a> {
        let obs = self.0.as_dyn_observer();
        std::mem::forget(self);
        HandshakeDropGuard(obs)
    }
}

impl<O: AsyncSocksSessionObserver + ?Sized> Drop for HandshakeDropGuard<'_, O> {
    fn drop(&mut self) {
        self.0
            .observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
    }
}

fn observe_cancellation<P: NativeFrontendReport, O: AsyncSocksSessionObserver + ?Sized>(
    report: &mut P,
    observer: &O,
    admitted_at: Instant,
) {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    report.observe(AsyncSocksSessionEvent::CancellationObserved, at, admitted_at);
}

#[derive(Debug, Eq, PartialEq)]
pub enum SniffOutcome {
    Sni { sni: String, wire_buf: Vec<u8> },
    Fallback { wire_buf: Vec<u8> },
    CleanEof,
    Cancelled,
}

#[derive(Default)]
struct TlsClientHelloAccumulator {
    wire_pos: usize,
    records: usize,
    reassembled: Vec<u8>,
    expected_hello_total: Option<usize>,
}

enum StepState {
    NeedMore,
    Done(Option<String>),
    Invalid,
}

impl TlsClientHelloAccumulator {
    fn advance(&mut self, wire_buf: &[u8]) -> StepState {
        loop {
            if let Some(total) = self.expected_hello_total
                && self.reassembled.len() >= total
            {
                let Some(hello_body) = self.reassembled.get(4..total) else {
                    return StepState::Invalid;
                };
                return match parse_client_hello_sni(hello_body) {
                    Ok(sni) => StepState::Done(sni),
                    Err(()) => StepState::Invalid,
                };
            }
            let Some(remaining) = wire_buf.get(self.wire_pos..) else {
                return StepState::NeedMore;
            };
            let Some((&[content_type, major_ver, _, len_hi, len_lo], after_hdr)) =
                remaining.split_first_chunk::<5>()
            else {
                return StepState::NeedMore;
            };
            // TLS Handshake content type (0x16) with SSLv3/TLS major version (0x03).
            if content_type != 0x16 || major_ver != 0x03 {
                return StepState::Invalid;
            }
            let record_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            if record_len == 0 || record_len > MAX_HANDSHAKE_PAYLOAD_BYTES {
                return StepState::Invalid;
            }
            let Some(payload) = after_hdr.get(..record_len) else {
                return StepState::NeedMore;
            };
            self.records += 1;
            if self.records > MAX_TLS_RECORDS {
                return StepState::Invalid;
            }
            if self.reassembled.len().saturating_add(record_len) > MAX_HANDSHAKE_PAYLOAD_BYTES {
                return StepState::Invalid;
            }
            self.reassembled.extend_from_slice(payload);
            self.wire_pos += 5 + record_len;
            if self.expected_hello_total.is_none()
                && let Some(&[handshake_type, b1, b2, b3]) = self.reassembled.first_chunk::<4>()
            {
                if handshake_type != 0x01 {
                    return StepState::Invalid;
                }
                let body_len =
                    (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
                let total = 4usize.saturating_add(body_len);
                if total > MAX_HANDSHAKE_PAYLOAD_BYTES {
                    return StepState::Invalid;
                }
                self.expected_hello_total = Some(total);
            }
        }
    }
}

fn parse_client_hello_sni(body: &[u8]) -> Result<Option<String>, ()> {
    // ClientHello: version(2) + random(32)
    let rest = body.get(34..).ok_or(())?;
    let (&session_id_len_u8, rest) = rest.split_first().ok_or(())?;
    let (_, rest) = rest
        .split_at_checked(usize::from(session_id_len_u8))
        .ok_or(())?;
    let (&[cs_hi, cs_lo], rest) = rest.split_first_chunk::<2>().ok_or(())?;
    let cipher_suites_len = usize::from(u16::from_be_bytes([cs_hi, cs_lo]));
    if cipher_suites_len == 0 || cipher_suites_len % 2 != 0 {
        return Err(());
    }
    let (_, rest) = rest.split_at_checked(cipher_suites_len).ok_or(())?;
    let (&comp_len_u8, rest) = rest.split_first().ok_or(())?;
    let comp_len = usize::from(comp_len_u8);
    if comp_len == 0 {
        return Err(());
    }
    let (_, rest) = rest.split_at_checked(comp_len).ok_or(())?;
    if rest.is_empty() {
        return Ok(None);
    }
    let (&[total_hi, total_lo], mut exts) = rest.split_first_chunk::<2>().ok_or(())?;
    let total_exts_len = usize::from(u16::from_be_bytes([total_hi, total_lo]));
    if exts.len() != total_exts_len {
        return Err(());
    }
    while !exts.is_empty() {
        let (&[ty_hi, ty_lo, len_hi, len_lo], after_hdr) =
            exts.split_first_chunk::<4>().ok_or(())?;
        let ext_type = u16::from_be_bytes([ty_hi, ty_lo]);
        let ext_payload_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let (ext_data, next_exts) = after_hdr.split_at_checked(ext_payload_len).ok_or(())?;
        exts = next_exts;
        if ext_type == 0x0000 {
            let (&[list_hi, list_lo], mut sni_list) =
                ext_data.split_first_chunk::<2>().ok_or(())?;
            let list_len = usize::from(u16::from_be_bytes([list_hi, list_lo]));
            if list_len != sni_list.len() {
                return Err(());
            }
            while !sni_list.is_empty() {
                let (&[name_type, nl_hi, nl_lo], after_name_hdr) =
                    sni_list.split_first_chunk::<3>().ok_or(())?;
                let name_len = usize::from(u16::from_be_bytes([nl_hi, nl_lo]));
                let (name_bytes, next_sni) =
                    after_name_hdr.split_at_checked(name_len).ok_or(())?;
                if name_type == 0x00 {
                    let sni = std::str::from_utf8(name_bytes).map_err(|_| ())?;
                    return Ok(Some(sni.to_owned()));
                }
                sni_list = next_sni;
            }
        }
    }
    Ok(None)
}

/// Reads and reassembles TLS `ClientHello` records from `stream` to extract the SNI hostname.
///
/// # Errors
///
/// Returns an `io::Error` if reading from `stream` fails with a non-interrupted I/O error.
pub async fn sniff_client_hello_sni<IO: AsyncRead + Unpin>(
    stream: &mut IO,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> io::Result<SniffOutcome> {
    let mut wire_buf = Vec::with_capacity(SNIFF_INITIAL_CAP_BYTES);
    let mut acc = TlsClientHelloAccumulator::default();
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        match acc.advance(&wire_buf) {
            StepState::Done(Some(sni)) => return Ok(SniffOutcome::Sni { sni, wire_buf }),
            StepState::Done(None) | StepState::Invalid => {
                return Ok(SniffOutcome::Fallback { wire_buf });
            }
            StepState::NeedMore => {}
        }
        let remaining = MAX_WIRE_PREBUF_BYTES.saturating_sub(wire_buf.len());
        if remaining == 0 {
            return Ok(SniffOutcome::Fallback { wire_buf });
        }
        let mut chunk = [0u8; 2048];
        let to_read = chunk.len().min(remaining);
        let Some(read_buf) = chunk.get_mut(..to_read) else {
            return Ok(SniffOutcome::Fallback { wire_buf });
        };
        let read_res = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(SniffOutcome::Cancelled),
            () = tokio::time::sleep_until(deadline) => {
                return Ok(SniffOutcome::Fallback { wire_buf });
            }
            res = stream.read(read_buf) => res,
        };
        let n = match read_res {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                tokio::task::yield_now().await;
                continue;
            }
            Err(err) => return Err(err),
        };
        if n == 0 {
            if wire_buf.is_empty() {
                return Ok(SniffOutcome::CleanEof);
            }
            return Ok(SniffOutcome::Fallback { wire_buf });
        }
        let Some(filled) = chunk.get(..n) else {
            return Ok(SniffOutcome::Fallback { wire_buf });
        };
        wire_buf.extend_from_slice(filled);
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Pre-TLS SNI router coordinates sniffing, route matching, and dispatch to external, DNS, or inbound slots"
)]
pub async fn serve_sni_router_tcp<D, O>(
    mut socket: InboundStreamIo,
    endpoint: InboundEndpointContext,
    inbound_tag: &str,
    plan: &SniRouterInboundPlan,
    config: &CoreConfigPlan,
    services: &Arc<SniRouterServices>,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
) -> AsyncRawSocksSessionReport
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let mut report = AsyncRawSocksSessionReport::new_report();
    let handshake_guard = HandshakeDropGuard(observer);
    let sniff_timeout = Duration::from_millis(plan.sniff_timeout_ms());
    let outcome = match sniff_client_hello_sni(&mut socket, sniff_timeout, cancellation).await {
        Ok(outcome) => outcome,
        Err(err) => {
            drop(handshake_guard);
            report.set_result(Err(SocksSessionError::Handshake(
                SocksHandshakeIoError::Read { kind: err.kind() },
            )
            .into()));
            report.finish_session_time(admitted_at.elapsed());
            return report;
        }
    };
    let (target, wire_buf) = match outcome {
        SniffOutcome::Cancelled => {
            drop(handshake_guard);
            observe_cancellation(&mut report, observer, admitted_at);
            report.set_result(Ok(AsyncRawSocksSessionTermination::Cancelled));
            report.finish_session_time(admitted_at.elapsed());
            return report;
        }
        SniffOutcome::CleanEof => {
            drop(handshake_guard);
            report.set_result(Err(SocksSessionError::Handshake(
                SocksHandshakeIoError::UnexpectedEof,
            )
            .into()));
            report.finish_session_time(admitted_at.elapsed());
            return report;
        }
        SniffOutcome::Sni { sni, wire_buf } => {
            let Some(target) = plan.match_sni(&sni) else {
                drop(handshake_guard);
                report.set_result(Ok(AsyncRawSocksSessionTermination::Blocked));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            };
            (target, wire_buf)
        }
        SniffOutcome::Fallback { wire_buf } => {
            let Some(target) = plan.default_target() else {
                drop(handshake_guard);
                report.set_result(Ok(AsyncRawSocksSessionTermination::Blocked));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            };
            (target, wire_buf)
        }
    };
    report.counters_mut().handshake_read_bytes += wire_buf.len() as u64;

    match target {
        SniRouterTarget::Dest(dest) => {
            drop(handshake_guard);
            report.observe(
                AsyncSocksSessionEvent::HandshakeFinished,
                Instant::now(),
                admitted_at,
            );
            let result = serve_external_dest(
                socket,
                wire_buf,
                endpoint,
                inbound_tag,
                dest,
                services,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                &mut report,
            )
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        SniRouterTarget::DnsInbound { dns_index, .. } => {
            drop(handshake_guard);
            if let Some(target_dns) = services.dns_slots.get(*dns_index) {
                Box::pin(crate::dns_inbound::serve_embedded_dns_stream(
                    target_dns,
                    socket,
                    wire_buf,
                    endpoint,
                    cancellation,
                ))
                .await;
                report.set_result(Ok(AsyncRawSocksSessionTermination::DirectionsClosed));
            } else {
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
            }
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        SniRouterTarget::Inbound { inbound_index, .. } => {
            dispatch_stream_to_slot_inner(
                socket,
                wire_buf,
                endpoint,
                *inbound_index,
                false,
                None,
                config,
                services,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                Some(handshake_guard),
            )
            .await
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Slot dispatcher forwards explicit socket, pre-buffered bytes, endpoint metadata, auth, config, services, and policy"
)]
pub async fn dispatch_stream_to_slot<D, O>(
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    inbound_index: usize,
    is_own_listener: bool,
    auth: Option<&SocksAsyncAuthHandle>,
    config: &CoreConfigPlan,
    services: &Arc<SniRouterServices>,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
) -> AsyncRawSocksSessionReport
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    dispatch_stream_to_slot_inner(
        socket,
        wire_buf,
        endpoint,
        inbound_index,
        is_own_listener,
        auth,
        config,
        services,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        observer,
        streams,
        None,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Recursive SNI-to-inbound slot dispatch boxes the future and resolves optional inbound detour services"
)]
fn dispatch_stream_to_slot_inner<'a, D, O>(
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    inbound_index: usize,
    is_own_listener: bool,
    auth: Option<&'a SocksAsyncAuthHandle>,
    config: &'a CoreConfigPlan,
    services: &'a Arc<SniRouterServices>,
    dispatcher: &'a D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &'a CancellationToken,
    observer: &'a O,
    streams: &'a StreamBudget,
    handshake_guard: Option<HandshakeDropGuard<'a, O>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = AsyncRawSocksSessionReport> + Send + 'a>>
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    Box::pin(async move {
        let Some(target_handler) = config.inbounds().get(inbound_index) else {
            drop(handshake_guard);
            let mut report = AsyncRawSocksSessionReport::new_report();
            report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
            report.finish_session_time(admitted_at.elapsed());
            return report;
        };
        if target_handler.detour().is_some() {
            let detoured_services = crate::inbound_detour::services_for_inbound_slot(
                services,
                inbound_index,
                policy,
            );
            return dispatch_stream_to_slot_with_services(
                socket,
                wire_buf,
                endpoint,
                inbound_index,
                is_own_listener,
                auth,
                config,
                &detoured_services,
                detoured_services.tcp_dispatcher.as_ref(),
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                handshake_guard,
            )
            .await;
        }
        dispatch_stream_to_slot_with_services(
            socket,
            wire_buf,
            endpoint,
            inbound_index,
            is_own_listener,
            auth,
            config,
            services,
            dispatcher,
            admitted_at,
            policy,
            cancellation,
            observer,
            streams,
            handshake_guard,
        )
        .await
    })
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Unified slot table dispatches accepted streams to every configured inbound protocol handler"
)]
async fn dispatch_stream_to_slot_with_services<D, O>(
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    inbound_index: usize,
    is_own_listener: bool,
    auth: Option<&SocksAsyncAuthHandle>,
    config: &CoreConfigPlan,
    services: &Arc<SniRouterServices>,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    handshake_guard: Option<HandshakeDropGuard<'_, O>>,
) -> AsyncRawSocksSessionReport
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let (Some(target_handler), Some(slot)) = (
        config.inbounds().get(inbound_index),
        services.slots.get(inbound_index),
    ) else {
        drop(handshake_guard);
        let mut report = AsyncRawSocksSessionReport::new_report();
        report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
        report.finish_session_time(admitted_at.elapsed());
        return report;
    };
    // A suspended match keeps space for its largest arm on every connection.
    // Pin the large handlers separately so only the selected slot pays for them.
    match slot {
        PreparedInboundSlot::Direct(direct) => {
            drop(handshake_guard);
            let client = InboundClientIo::from_plain_with_context(socket, wire_buf, endpoint);
            serve_direct_tcp_io(
                client,
                direct,
                is_own_listener,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
            )
            .await
        }
        PreparedInboundSlot::Proxy { protocol, security } => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let target_tag = Some(target_handler.tag());
            let hs_timeout = dispatcher
                .inbound_handshake_timeout(target_tag)
                .unwrap_or_else(|| policy.handshake().timeout());
            let client_res = match security {
                RawInboundSecurity::Tls(tls_cfg, reject_unknown_sni) => {
                    Box::pin(accept_proxy_tls_with_context(
                        socket,
                        wire_buf,
                        endpoint,
                        tls_cfg,
                        *reject_unknown_sni,
                        *protocol,
                        hs_timeout,
                        cancellation,
                    ))
                    .await
                    .map(Some)
                }
                RawInboundSecurity::None => Ok(Some(InboundClientIo::from_plain_with_context(
                    socket, wire_buf, endpoint,
                ))),
                RawInboundSecurity::Reality(reality_slot) => {
                    Box::pin(crate::http_proxy_inbound::accept_proxy_reality_with_context(
                        socket,
                        wire_buf,
                        endpoint,
                        reality_slot,
                        admitted_at,
                        cancellation,
                    ))
                    .await
                }
            };
            drop(handshake_guard);
            let client = match client_res {
                Ok(Some(client)) => client,
                Ok(None) => {
                    report.set_result(Ok(AsyncRawSocksSessionTermination::DirectionsClosed));
                    report.finish_session_time(admitted_at.elapsed());
                    return report;
                }
                Err(err) => {
                    if err.kind() == io::ErrorKind::Interrupted && cancellation.is_cancelled() {
                        observe_cancellation(&mut report, observer, admitted_at);
                        report.set_result(Ok(AsyncRawSocksSessionTermination::Cancelled));
                    } else {
                        report.set_result(Err(SocksSessionError::Handshake(
                            SocksHandshakeIoError::Read { kind: err.kind() },
                        )
                        .into()));
                    }
                    report.finish_session_time(admitted_at.elapsed());
                    return report;
                }
            };
            match protocol {
                ProxyProtocolKind::Http => {
                    let Some(http_plan) = target_handler.http() else {
                        report.set_result(Err(
                            SocksSessionError::Dispatch(TcpDispatchError::Internal).into(),
                        ));
                        report.finish_session_time(admitted_at.elapsed());
                        return report;
                    };
                    serve_http_inbound_io(
                        client,
                        HttpView::Http(http_plan),
                        dispatcher,
                        admitted_at,
                        policy,
                        cancellation,
                        observer,
                        streams,
                    )
                    .await
                }
                ProxyProtocolKind::Socks => {
                    let Some(socks_plan) = target_handler.socks() else {
                        report.set_result(Err(
                            SocksSessionError::Dispatch(TcpDispatchError::Internal).into(),
                        ));
                        report.finish_session_time(admitted_at.elapsed());
                        return report;
                    };
                    Box::pin(serve_native_socks_io(
                        client,
                        dispatcher,
                        SocksSessionContext {
                            plan: socks_plan,
                            auth,
                            admitted_at,
                            policy,
                            cancellation,
                            observer: observer.as_dyn_observer(),
                            streams,
                        },
                    ))
                    .await
                }
                ProxyProtocolKind::Mixed => {
                    let Some(mixed_plan) = target_handler.mixed() else {
                        report.set_result(Err(
                            SocksSessionError::Dispatch(TcpDispatchError::Internal).into(),
                        ));
                        report.finish_session_time(admitted_at.elapsed());
                        return report;
                    };
                    serve_mixed_inbound_session(
                        client,
                        mixed_plan,
                        dispatcher,
                        auth,
                        admitted_at,
                        policy,
                        cancellation,
                        observer,
                        streams,
                    )
                    .await
                }
            }
        }
        PreparedInboundSlot::Vless(vless) => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let guard = handshake_guard.unwrap_or(HandshakeDropGuard(observer));
            let result = crate::vless_inbound_transports::serve_vless_direct_listener(
                socket,
                wire_buf,
                endpoint,
                crate::vless_inbound_transports::VlessListenerContext {
                    prepared: vless,
                    services,
                    dispatcher,
                    admitted_at,
                    policy,
                    cancellation,
                    observer,
                    streams,
                },
                &mut report,
                guard,
            )
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos"
        ))]
        PreparedInboundSlot::Redirect(redirect) => {
            drop(handshake_guard);
            if !is_own_listener || !wire_buf.is_empty() {
                let mut report = AsyncRawSocksSessionReport::new_report();
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            }
            let route_local = endpoint.route_local();
            let peer = endpoint.verified_client().unwrap_or(endpoint.socket_local());
            let Ok(tcp_socket) = socket.try_into_tcp() else {
                let mut report = AsyncRawSocksSessionReport::new_report();
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            };
            redirect
                .serve_tcp_io(
                    tcp_socket,
                    route_local,
                    peer,
                    &dispatcher,
                    admitted_at,
                    policy,
                    cancellation,
                    observer.as_dyn_observer(),
                    streams,
                )
                .await
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        PreparedInboundSlot::Tproxy(tproxy) => {
            drop(handshake_guard);
            if !is_own_listener || !wire_buf.is_empty() {
                let mut report = AsyncRawSocksSessionReport::new_report();
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            }
            let route_local = endpoint.route_local();
            let peer = endpoint.verified_client().unwrap_or(endpoint.socket_local());
            let Ok(tcp_socket) = socket.try_into_tcp() else {
                let mut report = AsyncRawSocksSessionReport::new_report();
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            };
            tproxy
                .serve_tcp_io(
                    tcp_socket,
                    route_local,
                    peer,
                    &dispatcher,
                    admitted_at,
                    policy,
                    cancellation,
                    observer.as_dyn_observer(),
                    streams,
                )
                .await
        }
        #[cfg(feature = "transport-anytls")]
        PreparedInboundSlot::AnyTls(anytls) => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let guard = handshake_guard.unwrap_or(HandshakeDropGuard(observer));
            let result = Box::pin(crate::anytls_inbound::serve_anytls_direct_listener(
                socket,
                wire_buf,
                endpoint,
                anytls,
                services,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                &mut report,
                guard,
            ))
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        PreparedInboundSlot::Trojan(trojan) => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let guard = handshake_guard.unwrap_or(HandshakeDropGuard(observer));
            let result = Box::pin(crate::trojan_inbound::serve_trojan_direct_listener(
                socket,
                wire_buf,
                endpoint,
                trojan,
                services,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                &mut report,
                guard,
            ))
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        PreparedInboundSlot::Vmess(vmess) => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let guard = handshake_guard.unwrap_or(HandshakeDropGuard(observer));
            let result = crate::vmess_inbound::serve_vmess_direct_listener(
                socket,
                wire_buf,
                crate::vmess_inbound::VmessDirectListenerContext {
                    endpoint,
                    prepared: vmess,
                    services,
                    dispatcher,
                    admitted_at,
                    policy,
                    cancellation,
                    observer,
                    streams,
                },
                &mut report,
                guard,
            )
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        PreparedInboundSlot::Shadowsocks(ss) => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let guard = handshake_guard.unwrap_or(HandshakeDropGuard(observer));
            let result = Box::pin(crate::shadowsocks_inbound::serve_shadowsocks_direct_listener(
                socket,
                wire_buf,
                endpoint,
                ss,
                services,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                &mut report,
                guard,
            ))
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        PreparedInboundSlot::SniRouter => {
            drop(handshake_guard);
            if !is_own_listener || !wire_buf.is_empty() {
                let mut report = AsyncRawSocksSessionReport::new_report();
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            }
            let Some(sni_plan) = target_handler.sni_router() else {
                let mut report = AsyncRawSocksSessionReport::new_report();
                report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
                report.finish_session_time(admitted_at.elapsed());
                return report;
            };
            Box::pin(serve_sni_router_tcp(
                socket,
                endpoint,
                target_handler.tag(),
                sni_plan,
                config,
                services,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
            ))
            .await
        }
        PreparedInboundSlot::VlessReverse => {
            drop(handshake_guard);
            let mut report = AsyncRawSocksSessionReport::new_report();
            report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        #[cfg(feature = "transport-hysteria2")]
        PreparedInboundSlot::Hysteria2(_) => {
            drop(handshake_guard);
            let mut report = AsyncRawSocksSessionReport::new_report();
            report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        #[cfg(feature = "transport-tuic")]
        PreparedInboundSlot::Tuic(_) => {
            drop(handshake_guard);
            let mut report = AsyncRawSocksSessionReport::new_report();
            report.set_result(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()));
            report.finish_session_time(admitted_at.elapsed());
            report
        }
        #[cfg(feature = "transport-hysteria2")]
        PreparedInboundSlot::HysteriaRealm(realm_in) => {
            let mut report = AsyncRawSocksSessionReport::new_report();
            let guard = handshake_guard.unwrap_or(HandshakeDropGuard(observer));
            let result = Box::pin(crate::hysteria_realm::serve_hysteria_realm_tcp(
                socket,
                wire_buf,
                endpoint,
                realm_in,
                services,
                admitted_at,
                policy,
                cancellation,
                observer,
                &mut report,
                guard,
            ))
            .await;
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            report
        }
    }
}

enum ExternalUpstream {
    Tcp(tokio::net::TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "External SNI destination relay handles TCP/Unix dial, optional PROXY protocol header, wire replay, and bidirectional copy"
)]
async fn serve_external_dest<O: AsyncSocksSessionObserver + ?Sized>(
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    inbound_tag: &str,
    dest: &SniRouterDest,
    services: &SniRouterServices,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    if cancellation.is_cancelled() {
        observe_cancellation(report, observer, admitted_at);
        return Ok(AsyncRawSocksSessionTermination::Cancelled);
    }
    let deadline = admitted_at
        .checked_add(policy.establishment_timeout())
        .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;

    let (mut upstream, lease, reservation) = match &dest.target {
        SniRouterDestTarget::Tcp(tcp_target) => {
            let target_addrs = resolve_dest_addrs(
                tcp_target,
                &services.resolution_backend,
                services.selector.as_ref(),
                deadline,
                cancellation,
            )
            .await
            .map_err(SocksSessionError::Dispatch)?;

            let candidates: Vec<(SocketAddr, Option<IpAddr>)> =
                target_addrs.into_iter().map(|addr| (addr, None)).collect();
            let facts = RawSessionFacts::new();
            let (upstream, lease, reservation) = match connect_plain_tcp_candidates(
                &services.platform,
                PlatformNetworkPurpose::FreedomTcp,
                &candidates,
                deadline,
                None,
                cancellation,
                &facts,
            )
            .await
            {
                Ok(parts) => parts,
                Err(failure) => {
                    if cancellation.is_cancelled() {
                        observe_cancellation(report, observer, admitted_at);
                        return Ok(AsyncRawSocksSessionTermination::Cancelled);
                    }
                    return Err(SocksSessionError::Dispatch(match failure.kind {
                        crate::VlessRawFailureKind::Cancelled => TcpDispatchError::Cancelled,
                        crate::VlessRawFailureKind::Deadline => TcpDispatchError::DeadlineExceeded,
                        crate::VlessRawFailureKind::Platform(p) => TcpDispatchError::Platform(p),
                        _ => TcpDispatchError::Internal,
                    })
                    .into());
                }
            };
            (ExternalUpstream::Tcp(upstream), Some(lease), Some(reservation))
        }
        SniRouterDestTarget::Unix(unix_path) => {
            #[cfg(not(unix))]
            {
                let _ = unix_path;
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            }
            #[cfg(unix)]
            {
                let upstream = match select_establishment(
                    crate::listener_socket::connect_unix_stream(unix_path.as_ref()),
                    Some(deadline),
                    cancellation,
                )
                .await
                {
                    Ok(stream) => stream,
                    Err(_) if cancellation.is_cancelled() => {
                        observe_cancellation(report, observer, admitted_at);
                        return Ok(AsyncRawSocksSessionTermination::Cancelled);
                    }
                    Err(_) => {
                        return Err(SocksSessionError::Dispatch(
                            TcpDispatchError::SessionPreparation {
                                kind: io::ErrorKind::ConnectionRefused,
                            },
                        )
                        .into());
                    }
                };
                (ExternalUpstream::Unix(upstream), None, None)
            }
        }
    };

    if dest.proxy_protocol > 0 {
        let route_local = match &upstream {
            ExternalUpstream::Tcp(_) => endpoint.route_local(),
            #[cfg(unix)]
            ExternalUpstream::Unix(_) => match endpoint.verified_client() {
                Some(SocketAddr::V6(_)) => {
                    SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0)
                }
                _ => SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
            },
        };
        let encoded = encode_proxy_protocol_header(
            dest.proxy_protocol,
            endpoint.verified_client(),
            route_local,
        );
        if let Some(reason) = encoded.fallback_reason {
            services.log_runtime.emit_runtime(
                NativeLogLevel::Warn,
                "inbound.sniRouter",
                &format!(
                    "sniRouter inbound `{inbound_tag}`: PROXY protocol v{} falling back ({reason})",
                    dest.proxy_protocol
                ),
            );
        }
        match &mut upstream {
            ExternalUpstream::Tcp(tcp) => {
                write_all_deadline(tcp, &encoded.bytes, deadline, cancellation)
                    .await
                    .map_err(SocksSessionError::Dispatch)?;
            }
            #[cfg(unix)]
            ExternalUpstream::Unix(unix) => {
                write_all_deadline(unix, &encoded.bytes, deadline, cancellation)
                    .await
                    .map_err(SocksSessionError::Dispatch)?;
            }
        }
    }

    if !wire_buf.is_empty() {
        match &mut upstream {
            ExternalUpstream::Tcp(tcp) => {
                write_all_deadline(tcp, &wire_buf, deadline, cancellation)
                    .await
                    .map_err(SocksSessionError::Dispatch)?;
            }
            #[cfg(unix)]
            ExternalUpstream::Unix(unix) => {
                write_all_deadline(unix, &wire_buf, deadline, cancellation)
                    .await
                    .map_err(SocksSessionError::Dispatch)?;
            }
        }
    }
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
    report.counters_mut().uplink.committed_bytes += wire_buf.len() as u64;

    let (mut client_read, mut client_write) = tokio::io::split(socket);
    let relay = async {
        match upstream {
            ExternalUpstream::Tcp(tcp) => {
                let (mut up_read, mut up_write) = tokio::io::split(tcp);
                let upload = async {
                    let n = tokio::io::copy(&mut client_read, &mut up_write).await?;
                    let _ = up_write.shutdown().await;
                    Ok::<u64, io::Error>(n)
                };
                let download = async {
                    let n = tokio::io::copy(&mut up_read, &mut client_write).await?;
                    let _ = client_write.shutdown().await;
                    Ok::<u64, io::Error>(n)
                };
                tokio::try_join!(upload, download)
            }
            #[cfg(unix)]
            ExternalUpstream::Unix(unix) => {
                let (mut up_read, mut up_write) = tokio::io::split(unix);
                let upload = async {
                    let n = tokio::io::copy(&mut client_read, &mut up_write).await?;
                    let _ = up_write.shutdown().await;
                    Ok::<u64, io::Error>(n)
                };
                let download = async {
                    let n = tokio::io::copy(&mut up_read, &mut client_write).await?;
                    let _ = client_write.shutdown().await;
                    Ok::<u64, io::Error>(n)
                };
                tokio::try_join!(upload, download)
            }
        }
    };
    let res = tokio::select! {
        biased;
        () = cancellation.cancelled() => {
            drop((lease, reservation));
            observe_cancellation(report, observer, admitted_at);
            return Ok(AsyncRawSocksSessionTermination::Cancelled);
        }
        res = relay => res,
    };
    drop((lease, reservation));
    match res {
        Ok((up, down)) => {
            report.counters_mut().uplink.committed_bytes += up;
            report.counters_mut().downlink.committed_bytes += down;
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        }
        Err(_) if cancellation.is_cancelled() => {
            observe_cancellation(report, observer, admitted_at);
            Ok(AsyncRawSocksSessionTermination::Cancelled)
        }
        Err(_) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
    }
}

/// Resolves an external SNI-router TCP destination into ordered candidate socket
/// addresses with the selector-preferred address first.
///
/// # Errors
///
/// Returns [`TcpDispatchError`] if the domain name is invalid, resolution is cancelled, or no
/// address can be resolved.
pub async fn resolve_dest_addrs(
    target: &DirectTarget,
    backend: &ServerResolutionBackend,
    selector: &dyn AddressSelector,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, TcpDispatchError> {
    match &target.host {
        AddressPlan::Ip(ip) => Ok(vec![SocketAddr::new(ip.to_canonical(), target.port)]),
        AddressPlan::Domain(domain_text) => {
            let domain = DomainName::new(domain_text.clone())
                .map_err(|_| TcpDispatchError::InvalidDestination)?;
            let backend_c = backend.clone();
            let cancel_c = cancellation.clone();
            let raw_addrs = ResolutionBlockingBridge::default()
                .run(deadline, cancellation, move || {
                    backend_c.lookup_with_context(&domain, ResolveQuery::BOTH, deadline, &cancel_c)
                })
                .await
                .map_err(|err| match err {
                    weneed_routing_core::ResolveError::Cancelled => TcpDispatchError::Cancelled,
                    _ => TcpDispatchError::DnsNoAddress,
                })?;
            let mut unique = Vec::with_capacity(raw_addrs.len());
            for ip in raw_addrs {
                let canonical = ip.to_canonical();
                if !unique.contains(&canonical) {
                    unique.push(canonical);
                }
            }
            if unique.is_empty() {
                return Err(TcpDispatchError::DnsNoAddress);
            }
            let idx = selector.select(&unique).min(unique.len() - 1);
            if idx > 0 {
                unique.rotate_left(idx);
            }
            Ok(unique
                .into_iter()
                .map(|ip| SocketAddr::new(ip, target.port))
                .collect())
        }
    }
}

/// Resolves an external SNI-router TCP destination into a concrete primary socket address.
///
/// # Errors
///
/// Returns [`TcpDispatchError`] if the domain name is invalid, resolution is cancelled, or no
/// address can be resolved.
pub async fn resolve_dest_addr(
    target: &DirectTarget,
    backend: &ServerResolutionBackend,
    selector: &dyn AddressSelector,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<SocketAddr, TcpDispatchError> {
    resolve_dest_addrs(target, backend, selector, deadline, cancellation)
        .await?
        .into_iter()
        .next()
        .ok_or(TcpDispatchError::DnsNoAddress)
}

async fn write_all_deadline<IO: tokio::io::AsyncWrite + Unpin>(
    stream: &mut IO,
    bytes: &[u8],
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), TcpDispatchError> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
        res = async {
            stream.write_all(bytes).await?;
            stream.flush().await
        } => res.map_err(|_| TcpDispatchError::Internal),
    }
}
