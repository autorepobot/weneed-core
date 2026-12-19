// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native pre-TLS SNI demultiplexing router inbound (`protocol: "sniRouter"`).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{
    AddressPlan, DirectTarget, NativeLogLevel, SniRouterDest, SniRouterDestTarget,
    SniRouterInboundPlan, SniRouterTarget,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, DomainName, ResolveQuery};

use crate::inbound::{InboundServices, InboundStream, PendingStream, observe_cancellation};
use crate::native_socks_transport::NativeFrontendReport;
use crate::plain_tcp::connect_plain_tcp_candidates;
#[cfg(unix)]
use crate::raw_server_async_session::select_establishment;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};
use crate::vless_raw_state::RawSessionFacts;
use crate::ws_resolution::ResolutionBlockingBridge;
use crate::{
    PlatformNetworkPurpose, SocksHandshakeIoError, SocksSessionError, SocksSessionPolicy,
    TcpDispatchError,
};
use weneed_platform_net::connection_budget::StreamBudget;
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_stream_transport::proxy_protocol::{
    InboundEndpointContext, encode_proxy_protocol_header,
};

pub const MAX_HANDSHAKE_PAYLOAD_BYTES: usize = 16_384;
pub const MAX_TLS_RECORDS: usize = 16;
pub const MAX_WIRE_PREBUF_BYTES: usize = 16_464;
const SNIFF_INITIAL_CAP_BYTES: usize = 2048;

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
                let body_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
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
            let (&[list_hi, list_lo], mut sni_list) = ext_data.split_first_chunk::<2>().ok_or(())?;
            let list_len = usize::from(u16::from_be_bytes([list_hi, list_lo]));
            if list_len != sni_list.len() {
                return Err(());
            }
            while !sni_list.is_empty() {
                let (&[name_type, nl_hi, nl_lo], after_name_hdr) =
                    sni_list.split_first_chunk::<3>().ok_or(())?;
                let name_len = usize::from(u16::from_be_bytes([nl_hi, nl_lo]));
                let (name_bytes, next_sni) = after_name_hdr.split_at_checked(name_len).ok_or(())?;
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

/// Resolves one pre-TLS decision. A forwarded stream still owns its handshake.
pub(crate) async fn route<'a>(
    mut request: PendingStream<'a>,
    inbound_tag: &str,
    plan: &SniRouterInboundPlan,
    services: &InboundServices,
    report: &mut AsyncRawSocksSessionReport,
) -> Option<(usize, PendingStream<'a>)> {
    use AsyncRawSocksSessionTermination as End;
    let timeout = Duration::from_millis(plan.sniff_timeout_ms());
    let stream = &mut request.stream;
    let outcome = sniff_client_hello_sni(&mut stream.socket, timeout, stream.cancellation).await;
    let (target, prefix) = match outcome {
        Ok(SniffOutcome::Sni { sni, wire_buf }) => (plan.match_sni(&sni), wire_buf),
        Ok(SniffOutcome::Fallback { wire_buf }) => (plan.default_target(), wire_buf),
        Ok(SniffOutcome::Cancelled) => {
            drop(request.guard);
            observe_cancellation(report, stream.observer, stream.admitted_at);
            report.set_result(Ok(End::Cancelled));
            return None;
        }
        Ok(SniffOutcome::CleanEof) => {
            report.set_result(Err(SocksSessionError::Handshake(
                SocksHandshakeIoError::UnexpectedEof,
            )
            .into()));
            return None;
        }
        Err(err) => {
            report.set_result(Err(SocksSessionError::Handshake(
                SocksHandshakeIoError::Read { kind: err.kind() },
            )
            .into()));
            return None;
        }
    };
    let Some(target) = target else {
        report.set_result(Ok(End::Blocked));
        return None;
    };
    report.counters_mut().handshake_read_bytes += prefix.len() as u64;
    let result = match target {
        SniRouterTarget::Inbound { inbound_index, .. } => {
            request.prefix = prefix;
            return Some((*inbound_index, request));
        }
        SniRouterTarget::Dest(dest) => {
            drop(request.guard);
            report.observe(
                AsyncSocksSessionEvent::HandshakeFinished,
                Instant::now(),
                stream.admitted_at,
            );
            let InboundStream {
                socket,
                endpoint,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                outer_permit: _outer_permit,
            } = request.stream;
            serve_external_dest(
                socket,
                prefix,
                endpoint,
                inbound_tag,
                dest,
                services,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
                report,
            )
            .await
        }
        SniRouterTarget::DnsInbound { dns_index, .. } => {
            drop(request.guard);
            if let Some(target_dns) = services.table.dns(*dns_index) {
                let stream = request.stream;
                Box::pin(crate::dns_inbound::serve_embedded_dns_stream(
                    target_dns,
                    stream.socket,
                    prefix,
                    stream.endpoint,
                    stream.cancellation,
                ))
                .await;
                Ok(End::DirectionsClosed)
            } else {
                Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
            }
        }
    };
    report.set_result(result);
    None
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
    services: &InboundServices,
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
            (
                ExternalUpstream::Tcp(upstream),
                Some(lease),
                Some(reservation),
            )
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
                    weneed_platform_net::listener_socket::connect_unix_stream(unix_path.as_ref()),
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
