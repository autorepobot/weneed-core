// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use tokio::net::UdpSocket;
use weneed_config_adapter::{NativeDnsQueryPolicy, NativeMdnsPlan};
use weneed_reality_server_flight::CancellationToken;

use super::dhcp::{combine_simple_responses, sanitize_unauthenticated_records};
use super::native::NativeRequest;
use super::{
    CACHE_TTL_CAP, DnsQuery, FrontendDnsMetadata, FrontendDnsSource, LookupFailure, LookupOutcome,
    MAX_DNS_MESSAGE_BYTES, ParsedDnsResponse, PreparedDnsTransport, QueryFamily,
    cancel_or_timeout, endpoint_attempt_deadline, map_platform_failure,
    parse_dns_response_details_bounded, platform_with_local_dns_dial, prepare_record_question,
    prepare_transport_dns_query, saturating_increment, with_dns_path_admission,
};
use crate::{PlatformNetwork, PlatformNetworkPurpose};

static PROCESS_MDNS_ENDPOINT: OnceLock<Mutex<Option<SocketAddr>>> = OnceLock::new();

/// Configures a process-wide mock unicast endpoint for `dns.resolvers[].type: "mdns"`
/// (CLI flag `--mdns-test-endpoint <ip:port>`).
///
/// # Errors
/// Returns an error if `<spec>` is not a valid socket address.
pub fn set_process_mdns_test_endpoint(spec: &str) -> Result<(), String> {
    let addr: SocketAddr = spec
        .trim()
        .parse()
        .map_err(|_| format!("invalid --mdns-test-endpoint \"{spec}\": expected ip:port"))?;
    let lock = PROCESS_MDNS_ENDPOINT.get_or_init(|| Mutex::new(None));
    *lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(addr);
    Ok(())
}

fn mdns_target_endpoints(
    _plan: &NativeMdnsPlan,
    platform: &PlatformNetwork,
    wants_v6: bool,
) -> Vec<SocketAddr> {
    if let Some(ep) = platform
        .local_dns_test_overrides()
        .and_then(|ov| ov.mdns_endpoint)
    {
        return vec![ep];
    }
    if let Some(guard) = PROCESS_MDNS_ENDPOINT
        .get()
        .and_then(|m| m.lock().ok())
        && let Some(ep) = *guard
    {
        return vec![ep];
    }
    let mut eps = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353)];
    if wants_v6 {
        eps.push(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
            5353,
        ));
    }
    eps
}

pub(super) fn is_mdns_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    let matches_suffix = |suffix: &str| {
        trimmed.eq_ignore_ascii_case(suffix)
            || trimmed
                .len()
                .checked_sub(suffix.len() + 1)
                .is_some_and(|dot_idx| {
                    dot_idx > 0
                        && trimmed.as_bytes().get(dot_idx) == Some(&b'.')
                        && trimmed
                            .as_bytes()
                            .get(dot_idx + 1..)
                            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
                })
    };
    matches_suffix("local")
        || matches_suffix("254.169.in-addr.arpa")
        || matches_suffix("8.e.f.ip6.arpa")
        || matches_suffix("9.e.f.ip6.arpa")
        || matches_suffix("a.e.f.ip6.arpa")
        || matches_suffix("b.e.f.ip6.arpa")
}

/// Normalizes an mDNS wire response so downstream parsers receive standard DNS framing:
/// - accepts RFC 6762 `ID == 0` or echoed `query.id`, rewriting ID to `expected_id`
/// - clears `AD` (bit `0x0020`) since mDNS is an unauthenticated multicast channel
/// - strips cache-flush / unicast-response bit (`0x8000`) from non-OPT question & RR classes
///
/// # Errors
/// Returns [`LookupFailure::MalformedResponse`] if `raw` is truncated, exceeds
/// the maximum DNS message length, has unexpected ID or header flags, or
/// contains malformed DNS names or resource record bounds.
pub fn normalize_mdns_wire_response(
    raw: &[u8],
    expected_id: u16,
) -> Result<Vec<u8>, LookupFailure> {
    if raw.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(LookupFailure::MalformedResponse);
    }
    let [id0, id1, f0, f1, qd0, qd1, an0, an1, ns0, ns1, ar0, ar1] = raw
        .first_chunk::<12>()
        .copied()
        .ok_or(LookupFailure::MalformedResponse)?;
    let rx_id = u16::from_be_bytes([id0, id1]);
    let flags = u16::from_be_bytes([f0, f1]);
    if (rx_id != expected_id && rx_id != 0) || (flags & 0x8000) == 0 || (flags & 0x7800) != 0 || (flags & 0x000f) != 0 {
        return Err(LookupFailure::MalformedResponse);
    }
    let qd = u16::from_be_bytes([qd0, qd1]);
    let an = u16::from_be_bytes([an0, an1]);
    let ns = u16::from_be_bytes([ns0, ns1]);
    let ar = u16::from_be_bytes([ar0, ar1]);
    let mut out = raw.to_vec();
    if let Some(hdr) = out.first_chunk_mut::<4>() {
        let [hi, lo] = expected_id.to_be_bytes();
        hdr[0] = hi;
        hdr[1] = lo;
        hdr[3] &= !0x20; // authenticatedChannel: false -> AD = 0
    }

    let mut cursor = 12_usize;
    for _ in 0..qd {
        skip_wire_name(&out, &mut cursor)?;
        let qend = cursor
            .checked_add(4)
            .ok_or(LookupFailure::MalformedResponse)?;
        let qtype_class: &mut [u8; 4] = out
            .get_mut(cursor..qend)
            .and_then(|s| s.try_into().ok())
            .ok_or(LookupFailure::MalformedResponse)?;
        let qclass = u16::from_be_bytes([qtype_class[2], qtype_class[3]]) & 0x7fff;
        let [hi, lo] = qclass.to_be_bytes();
        qtype_class[2] = hi;
        qtype_class[3] = lo;
        cursor = qend;
    }
    let rr_total = usize::from(an)
        .saturating_add(usize::from(ns))
        .saturating_add(usize::from(ar));
    if rr_total > 1024 {
        return Err(LookupFailure::MalformedResponse);
    }
    for _ in 0..rr_total {
        skip_wire_name(&out, &mut cursor)?;
        let hdr_end = cursor
            .checked_add(10)
            .ok_or(LookupFailure::MalformedResponse)?;
        let hdr: &mut [u8; 10] = out
            .get_mut(cursor..hdr_end)
            .and_then(|s| s.try_into().ok())
            .ok_or(LookupFailure::MalformedResponse)?;
        let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
        if rtype != 41 {
            let class = u16::from_be_bytes([hdr[2], hdr[3]]) & 0x7fff;
            let [hi, lo] = class.to_be_bytes();
            hdr[2] = hi;
            hdr[3] = lo;
        }
        let rdlen = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
        cursor = hdr_end
            .checked_add(rdlen)
            .filter(|end| *end <= out.len())
            .ok_or(LookupFailure::MalformedResponse)?;
    }
    Ok(out)
}

fn skip_wire_name(msg: &[u8], cursor: &mut usize) -> Result<(), LookupFailure> {
    let mut pos = *cursor;
    let mut jumped = false;
    let mut seen = HashSet::new();
    for _ in 0..=128 {
        let len = *msg.get(pos).ok_or(LookupFailure::MalformedResponse)?;
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(pos + 1).ok_or(LookupFailure::MalformedResponse)?;
            let ptr = usize::from(u16::from(len & 0x3f) << 8 | u16::from(lo));
            if ptr >= msg.len() || !seen.insert(ptr) {
                return Err(LookupFailure::MalformedResponse);
            }
            if !jumped {
                *cursor = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if len > 63 {
            return Err(LookupFailure::MalformedResponse);
        }
        pos += 1;
        if len == 0 {
            if !jumped {
                *cursor = pos;
            }
            return Ok(());
        }
        pos = pos
            .checked_add(usize::from(len))
            .filter(|end| *end <= msg.len())
            .ok_or(LookupFailure::MalformedResponse)?;
    }
    Err(LookupFailure::MalformedResponse)
}

fn select_ipv4_multicast_interface(
    socket: &std::net::UdpSocket,
    interfaces: &[Box<str>],
) -> Result<Option<Ipv4Addr>, LookupFailure> {
    if let Ok(SocketAddr::V4(v4)) = socket.local_addr()
        && !v4.ip().is_unspecified()
    {
        return Ok(Some(*v4.ip()));
    }
    #[cfg(windows)]
    {
        let Ok(mut adapters) = weneed_network_source::query_adapter_dns_info() else {
            return if interfaces.is_empty() {
                Ok(None)
            } else {
                Err(LookupFailure::Network)
            };
        };
        adapters.retain(|a| a.is_up && !a.is_loopback && !a.is_tunnel && !a.ipv4_addresses.is_empty());
        if !interfaces.is_empty() {
            for wanted in interfaces {
                if let Some(found) = adapters.iter().find(|a| {
                    a.name.eq_ignore_ascii_case(wanted)
                        || a.friendly_name.eq_ignore_ascii_case(wanted)
                }) {
                    return Ok(found.ipv4_addresses.first().copied());
                }
            }
            return Err(LookupFailure::Network);
        }
        adapters.sort_by_key(|a| (!a.has_default_route_v4, a.ipv4_metric, a.if_index));
        Ok(adapters
            .first()
            .and_then(|a| a.ipv4_addresses.first().copied()))
    }
    #[cfg(target_os = "linux")]
    {
        use weneed_network_source::linux::{
            IFF_POINTOPOINT, detect_default_ipv4_interface, query_linux_interfaces,
        };
        let Ok(infos) = query_linux_interfaces() else {
            return if interfaces.is_empty() {
                Ok(None)
            } else {
                Err(LookupFailure::Network)
            };
        };
        let eligible: Vec<(String, Ipv4Addr)> = infos
            .into_iter()
            .filter(|info| {
                info.is_up()
                    && !info.is_loopback()
                    && (info.flags & IFF_POINTOPOINT) == 0
            })
            .filter_map(|info| {
                let v4 = info.addresses.iter().find_map(|addr| match addr.addr {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })?;
                Some((info.name, v4))
            })
            .collect();
        if !interfaces.is_empty() {
            for wanted in interfaces {
                if let Some((_, v4)) = eligible
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                {
                    return Ok(Some(*v4));
                }
            }
            return Err(LookupFailure::Network);
        }
        if let Ok(Some(def)) = detect_default_ipv4_interface()
            && let Some((_, v4)) = eligible
                .iter()
                .find(|(name, _)| *name == def.interface.name)
        {
            return Ok(Some(*v4));
        }
        Ok(eligible.first().map(|(_, v4)| *v4))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if interfaces.is_empty() {
            Ok(None)
        } else {
            Err(LookupFailure::Network)
        }
    }
}

fn select_ipv6_multicast_interface(
    interfaces: &[Box<str>],
) -> Result<Option<u32>, LookupFailure> {
    #[cfg(windows)]
    {
        let Ok(mut adapters) = weneed_network_source::query_adapter_dns_info() else {
            return if interfaces.is_empty() {
                Ok(None)
            } else {
                Err(LookupFailure::Network)
            };
        };
        adapters.retain(|a| a.is_up && !a.is_loopback && !a.is_tunnel && !a.ipv6_addresses.is_empty());
        if !interfaces.is_empty() {
            for wanted in interfaces {
                if let Some(found) = adapters.iter().find(|a| {
                    a.name.eq_ignore_ascii_case(wanted)
                        || a.friendly_name.eq_ignore_ascii_case(wanted)
                }) {
                    return Ok(Some(if found.ipv6_if_index != 0 {
                        found.ipv6_if_index
                    } else {
                        found.if_index
                    }));
                }
            }
            return Err(LookupFailure::Network);
        }
        adapters.sort_by_key(|a| (!a.has_default_route_v6, a.ipv6_metric, a.if_index));
        Ok(adapters.first().map(|a| {
            if a.ipv6_if_index != 0 {
                a.ipv6_if_index
            } else {
                a.if_index
            }
        }))
    }
    #[cfg(target_os = "linux")]
    {
        use weneed_network_source::linux::{
            IFF_POINTOPOINT, detect_default_ipv6_interface, query_linux_interfaces,
        };
        let Ok(infos) = query_linux_interfaces() else {
            return if interfaces.is_empty() {
                Ok(None)
            } else {
                Err(LookupFailure::Network)
            };
        };
        let eligible: Vec<_> = infos
            .into_iter()
            .filter(|info| {
                info.is_up()
                    && !info.is_loopback()
                    && (info.flags & IFF_POINTOPOINT) == 0
                    && info.addresses.iter().any(|a| a.addr.is_ipv6())
            })
            .collect();
        if !interfaces.is_empty() {
            for wanted in interfaces {
                if let Some(info) = eligible
                    .iter()
                    .find(|info| info.name.eq_ignore_ascii_case(wanted))
                {
                    return Ok(Some(info.index));
                }
            }
            return Err(LookupFailure::Network);
        }
        if let Ok(Some(def)) = detect_default_ipv6_interface()
            && let Some(info) = eligible.iter().find(|info| info.name == def.interface.name)
        {
            return Ok(Some(info.index));
        }
        Ok(eligible.first().map(|info| info.index))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if interfaces.is_empty() {
            Ok(None)
        } else {
            Err(LookupFailure::Network)
        }
    }
}

struct MdnsQueryCtx<'a> {
    endpoint: SocketAddr,
    deadline: Instant,
    cancellation: tokio::sync::watch::Receiver<bool>,
    platform: &'a PlatformNetwork,
    network_cancellation: &'a CancellationToken,
    scope: Option<crate::ResolverScope>,
    interfaces: &'a [Box<str>],
}

enum MdnsEndpointStep {
    Done(Box<LookupOutcome>),
    Retry(LookupFailure),
}

fn configure_mdns_multicast_socket(
    socket: &std::net::UdpSocket,
    endpoint: SocketAddr,
    interfaces: &[Box<str>],
) -> Result<(), LookupFailure> {
    if endpoint.is_ipv4() {
        let sock = socket2::SockRef::from(socket);
        let _ = sock.set_multicast_loop_v4(true);
        let _ = sock.set_multicast_ttl_v4(255);
        if let Some(if_v4) = select_ipv4_multicast_interface(socket, interfaces)? {
            let _ = sock.set_multicast_if_v4(&if_v4);
        }
    } else if endpoint.is_ipv6() {
        let sock = socket2::SockRef::from(socket);
        let _ = sock.set_multicast_loop_v6(true);
        let _ = sock.set_multicast_hops_v6(255);
        if let Some(if_idx) = select_ipv6_multicast_interface(interfaces)? {
            let _ = sock.set_multicast_if_v6(if_idx);
        }
    }
    Ok(())
}

async fn exchange_mdns_packet(
    socket: &UdpSocket,
    wire: &[u8],
    query: &DnsQuery,
    endpoint: SocketAddr,
    deadline: Instant,
    cancellation: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let is_multicast = endpoint.ip().is_multicast();
    let sent = cancel_or_timeout(socket.send_to(wire, endpoint), deadline, cancellation)
        .await?
        .map_err(|_| LookupFailure::Network)?;
    if sent != wire.len() {
        return Err(LookupFailure::Network);
    }
    let mut buf = vec![0_u8; MAX_DNS_MESSAGE_BYTES];
    let mut ignored = 0_usize;
    loop {
        let (len, src) = cancel_or_timeout(socket.recv_from(&mut buf), deadline, cancellation)
            .await?
            .map_err(|_| LookupFailure::Network)?;
        if (!is_multicast && src != endpoint) || (is_multicast && src.port() != endpoint.port()) {
            ignored = ignored.saturating_add(1);
            if ignored > 8 {
                return Err(LookupFailure::MalformedResponse);
            }
            continue;
        }
        let Some(packet) = buf.get(..len) else {
            return Err(LookupFailure::MalformedResponse);
        };
        let Ok(normalized) = normalize_mdns_wire_response(packet, query.id) else {
            ignored = ignored.saturating_add(1);
            if ignored > 8 {
                return Err(LookupFailure::MalformedResponse);
            }
            continue;
        };
        let mut parsed =
            parse_dns_response_details_bounded(&normalized, query, MAX_DNS_MESSAGE_BYTES)?;
        if let Some(records) = parsed.records.as_mut() {
            sanitize_unauthenticated_records(records);
        }
        return Ok(parsed);
    }
}

async fn query_mdns_udp(
    query: &DnsQuery,
    mut ctx: MdnsQueryCtx<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let endpoint = ctx.endpoint;
    let is_multicast = endpoint.ip().is_multicast();
    let mut wire = query.bytes.clone();
    if let Some(hdr) = wire.first_chunk_mut::<12>() {
        if is_multicast {
            hdr[0] = 0;
            hdr[1] = 0;
        }
        hdr[2] &= !0x01; // RD = 0 for mDNS
        hdr[3] &= !0x20; // AD = 0
    }
    let bind_addr = if endpoint.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0_u16; 8], 0))
    };
    if *ctx.cancellation.borrow() {
        return Err(LookupFailure::Cancelled);
    }
    if Instant::now() >= ctx.deadline {
        return Err(LookupFailure::DeadlineExceeded);
    }
    let _permit = ctx
        .platform
        .reserve_outbound_socket()
        .map_err(map_platform_failure)?;
    let (socket, path_lease) = ctx
        .platform
        .create_bound_udp_for_query_scoped(
            PlatformNetworkPurpose::DnsClassicUdp,
            bind_addr,
            ctx.deadline,
            ctx.network_cancellation,
            ctx.scope,
        )
        .map_err(map_platform_failure)?;
    if is_multicast {
        configure_mdns_multicast_socket(&socket, endpoint, ctx.interfaces)?;
    }
    let socket = UdpSocket::from_std(socket).map_err(|_| LookupFailure::Network)?;
    let query_io = exchange_mdns_packet(
        &socket,
        &wire,
        query,
        endpoint,
        ctx.deadline,
        &mut ctx.cancellation,
    );
    let path_cancelled = async {
        if let Some(lease) = &path_lease {
            lease.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        biased;
        () = path_cancelled => Err(LookupFailure::NetworkScope),
        result = with_dns_path_admission(ctx.platform, path_lease.as_ref(), ctx.scope, query_io) => {
            if result.is_ok() && path_lease.as_ref().is_some_and(crate::PathLease::is_revoked) {
                Err(LookupFailure::NetworkScope)
            } else {
                result
            }
        }
    }
}

fn build_mdns_dial_platform_for_interface(
    plan: &NativeMdnsPlan,
    platform: &PlatformNetwork,
    target_iface: Option<&str>,
) -> PlatformNetwork {
    let mut dial_platform = platform_with_local_dns_dial(platform, &plan.dial);
    let effective_iface: Option<Box<str>> = target_iface
        .map(Box::from)
        .or_else(|| plan.dial.bind_interface.clone());
    if let Some(ref iface) = effective_iface {
        let mut outbound = dial_platform.outbound_dial().cloned().unwrap_or_default();
        outbound.bind_interface = Some(iface.clone());
        outbound.auto_detect_interface = false;
        dial_platform = dial_platform.with_outbound_dial(outbound);
        #[cfg(target_os = "linux")]
        {
            let mut lcfg = dial_platform.linux_dial().cloned().unwrap_or_default();
            lcfg.bind_interface = Some(iface.clone());
            lcfg.auto_detect_interface = false;
            if plan.dial.routing_mark != 0 {
                lcfg.routing_mark = plan.dial.routing_mark;
            }
            dial_platform = dial_platform.with_linux_dial(lcfg);
        }
    } else if !plan.interfaces.is_empty() {
        let mut outbound = dial_platform.outbound_dial().cloned().unwrap_or_default();
        outbound.auto_detect_interface = false;
        dial_platform = dial_platform.with_outbound_dial(outbound);
    }
    #[cfg(target_os = "linux")]
    if plan.dial.routing_mark != 0 {
        let mut lcfg = dial_platform.linux_dial().cloned().unwrap_or_default();
        lcfg.routing_mark = plan.dial.routing_mark;
        dial_platform = dial_platform.with_linux_dial(lcfg);
    }
    dial_platform
}

async fn query_mdns_record_endpoint(
    random: &SystemRandom,
    domain: &str,
    rec: &super::wire_records::RecordQuestion,
    ctx: MdnsQueryCtx<'_>,
) -> MdnsEndpointStep {
    let endpoint = ctx.endpoint;
    let query = match prepare_record_question(
        random,
        domain,
        rec,
        PreparedDnsTransport::Classic,
    ) {
        Ok(q) => q,
        Err(err) => return MdnsEndpointStep::Done(Box::new(LookupOutcome::failure(err))),
    };
    match query_mdns_udp(&query, ctx).await {
        Ok(parsed) => {
            let Some(mut records) = parsed.records else {
                return MdnsEndpointStep::Retry(LookupFailure::MalformedResponse);
            };
            sanitize_unauthenticated_records(&mut records);
            let addresses = std::mem::take(&mut records.addresses);
            let expires = records.cache_expiry(CACHE_TTL_CAP);
            let res_rcode = records.rcode;
            let metadata = FrontendDnsMetadata {
                records: Some(std::sync::Arc::new(records)),
                source: FrontendDnsSource::Upstream,
                server: Some(endpoint),
                ..FrontendDnsMetadata::default()
            };
            let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
            out.result = Ok(if res_rcode == 0 {
                addresses
            } else {
                Vec::new()
            });
            out.observed_expiry = expires;
            out.metadata = metadata;
            MdnsEndpointStep::Done(Box::new(out))
        }
        Err(LookupFailure::Cancelled) => {
            MdnsEndpointStep::Done(Box::new(LookupOutcome::failure(LookupFailure::Cancelled)))
        }
        Err(err) => MdnsEndpointStep::Retry(err),
    }
}

async fn query_mdns_simple_endpoint(
    random: &SystemRandom,
    request: &NativeRequest,
    ctx: MdnsQueryCtx<'_>,
) -> LookupOutcome {
    let endpoint = ctx.endpoint;
    let q4 = request.query.wants_ipv4().then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv4,
            PreparedDnsTransport::Classic,
            None,
        )
    });
    let q6 = request.query.wants_ipv6().then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv6,
            PreparedDnsTransport::Classic,
            None,
        )
    });
    let r4 = match q4 {
        Some(Ok(ref q)) => Some(
            query_mdns_udp(
                q,
                MdnsQueryCtx {
                    endpoint: ctx.endpoint,
                    deadline: ctx.deadline,
                    cancellation: ctx.cancellation.clone(),
                    platform: ctx.platform,
                    network_cancellation: ctx.network_cancellation,
                    scope: ctx.scope,
                    interfaces: ctx.interfaces,
                },
            )
            .await,
        ),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    let r6 = match q6 {
        Some(Ok(ref q)) => Some(query_mdns_udp(q, ctx).await),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    combine_simple_responses(r4, r6, endpoint)
}

async fn resolve_on_interface(
    plan: &NativeMdnsPlan,
    request: &NativeRequest,
    record: Option<&super::wire_records::RecordQuestion>,
    runtime: &super::native::LocalResolverRuntime<'_>,
    deadline: Instant,
    target_iface: Option<&str>,
    iface_slice: &[Box<str>],
) -> LookupOutcome {
    let super::native::LocalResolverRuntime {
        platform,
        network_cancellation,
        resolver_scope,
        random,
        counters,
    } = *runtime;
    let dial_platform = build_mdns_dial_platform_for_interface(plan, platform, target_iface);
    let endpoints = mdns_target_endpoints(plan, &dial_platform, request.query.wants_ipv6());
    let mut first_error = None;

    for (pos, endpoint) in endpoints.iter().copied().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
        }
        let attempt_deadline = endpoint_attempt_deadline(
            now,
            deadline,
            endpoints.len().saturating_sub(pos),
        );
        saturating_increment(&counters.udp_queries);
        let ctx = MdnsQueryCtx {
            endpoint,
            deadline: attempt_deadline,
            cancellation: request.cancellation.clone(),
            platform: &dial_platform,
            network_cancellation,
            scope: resolver_scope,
            interfaces: iface_slice,
        };
        if let Some(rec) = record {
            match query_mdns_record_endpoint(random, request.domain.as_str(), rec, ctx).await {
                MdnsEndpointStep::Done(out) => return *out,
                MdnsEndpointStep::Retry(err) => {
                    first_error.get_or_insert(err);
                }
            }
        } else {
            let outcome = query_mdns_simple_endpoint(random, request, ctx).await;
            if outcome.result.is_ok() || matches!(outcome.result, Err(LookupFailure::Cancelled)) {
                return outcome;
            }
            if let Err(err) = outcome.result {
                first_error.get_or_insert(err);
            }
        }
    }
    LookupOutcome::failure(first_error.unwrap_or(LookupFailure::EmptyResponse))
}

fn has_positive_mdns_answer(outcome: &LookupOutcome) -> bool {
    outcome.result.as_ref().is_ok_and(|addrs| {
        !addrs.is_empty()
            || outcome
                .metadata
                .records
                .as_ref()
                .is_some_and(|r| r.rcode == 0 && !r.sections[0].is_empty())
    })
}

async fn fanout_mdns_interfaces<'a>(
    mut futures: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = LookupOutcome> + Send + 'a>>>,
) -> LookupOutcome {
    let mut best_empty_ok: Option<LookupOutcome> = None;
    let mut first_error: Option<LookupFailure> = None;
    let mut saw_cancelled = false;
    std::future::poll_fn(|cx| {
        let mut idx = 0;
        while let Some(fut) = futures.get_mut(idx) {
            match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(outcome) => {
                    drop(futures.swap_remove(idx));
                    if has_positive_mdns_answer(&outcome) {
                        futures.clear();
                        return std::task::Poll::Ready(outcome);
                    }
                    match &outcome.result {
                        Ok(_) => {
                            if best_empty_ok.is_none() {
                                best_empty_ok = Some(outcome);
                            }
                        }
                        Err(LookupFailure::Cancelled) => {
                            saw_cancelled = true;
                        }
                        Err(err) => {
                            first_error.get_or_insert(*err);
                        }
                    }
                }
                std::task::Poll::Pending => {
                    idx += 1;
                }
            }
        }
        if futures.is_empty() {
            if let Some(ok) = best_empty_ok.take() {
                std::task::Poll::Ready(ok)
            } else if saw_cancelled {
                std::task::Poll::Ready(LookupOutcome::failure(LookupFailure::Cancelled))
            } else {
                std::task::Poll::Ready(LookupOutcome::failure(
                    first_error.unwrap_or(LookupFailure::EmptyResponse),
                ))
            }
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

pub(super) async fn resolve(
    plan: &NativeMdnsPlan,
    request: &NativeRequest,
    policy: NativeDnsQueryPolicy,
    runtime: &super::native::LocalResolverRuntime<'_>,
) -> LookupOutcome {
    if !is_mdns_domain(request.domain.as_str()) {
        return LookupOutcome::failure(LookupFailure::ResponseCode(3));
    }
    let deadline = if let Some(secs) = plan.dial.connect_timeout_secs {
        request
            .deadline
            .min(Instant::now() + std::time::Duration::from_secs(secs.max(1)))
    } else {
        request.deadline
    };
    let _ = policy;
    let mut record = request.record_for_subnet(None);
    if let Some(rec) = record.as_mut() {
        rec.client_subnet = None;
    }

    if plan.interfaces.len() <= 1 {
        return resolve_on_interface(
            plan,
            request,
            record.as_ref(),
            runtime,
            deadline,
            plan.interfaces.first().map(AsRef::as_ref),
            &plan.interfaces,
        )
        .await;
    }

    let mut futures: Vec<
        std::pin::Pin<Box<dyn std::future::Future<Output = LookupOutcome> + Send + '_>>,
    > = Vec::with_capacity(plan.interfaces.len());
    for iface_slice in plan.interfaces.chunks(1) {
        let Some(iface_name) = iface_slice.first().map(AsRef::as_ref) else {
            continue;
        };
        futures.push(Box::pin(resolve_on_interface(
            plan,
            request,
            record.as_ref(),
            runtime,
            deadline,
            Some(iface_name),
            iface_slice,
        )));
    }
    fanout_mdns_interfaces(futures).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_dial_platform_binds_each_configured_interface_independently() {
        let base_platform = PlatformNetwork::new(
            std::sync::Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let plan = NativeMdnsPlan {
            interfaces: vec![Box::from("eth0"), Box::from("wlan0")].into_boxed_slice(),
            dial: weneed_config_adapter::NativeLocalDnsDialPlan::default(),
        };
        let p0 = build_mdns_dial_platform_for_interface(&plan, &base_platform, Some("eth0"));
        let p1 = build_mdns_dial_platform_for_interface(&plan, &base_platform, Some("wlan0"));
        assert_eq!(
            p0.outbound_dial().and_then(|d| d.bind_interface.as_deref()),
            Some("eth0")
        );
        assert_eq!(
            p1.outbound_dial().and_then(|d| d.bind_interface.as_deref()),
            Some("wlan0")
        );
        assert!(!p0.outbound_dial().unwrap().auto_detect_interface);
        assert!(!p1.outbound_dial().unwrap().auto_detect_interface);
    }

    #[tokio::test]
    async fn mdns_fanout_succeeds_from_second_interface_when_first_fails_or_is_empty() {
        let expected_ip: IpAddr = "192.0.2.44".parse().unwrap();
        let f_fail: std::pin::Pin<Box<dyn std::future::Future<Output = LookupOutcome> + Send>> =
            Box::pin(async { LookupOutcome::failure(LookupFailure::Network) });
        let f_empty: std::pin::Pin<Box<dyn std::future::Future<Output = LookupOutcome> + Send>> =
            Box::pin(async {
                let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
                out.result = Ok(Vec::new());
                out
            });
        let f_good: std::pin::Pin<Box<dyn std::future::Future<Output = LookupOutcome> + Send>> =
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
                out.result = Ok(vec![expected_ip]);
                out
            });
        let outcome = fanout_mdns_interfaces(vec![f_fail, f_empty, f_good]).await;
        assert_eq!(outcome.result.unwrap(), vec![expected_ip]);

        // Negative: all interfaces failing returns failure.
        let all_fail = fanout_mdns_interfaces(vec![
            Box::pin(async { LookupOutcome::failure(LookupFailure::Network) }),
            Box::pin(async { LookupOutcome::failure(LookupFailure::DeadlineExceeded) }),
        ])
        .await;
        assert!(all_fail.result.is_err());
    }
}

#[cfg(test)]
mod mdns_nonzero_rcode_discard_tests {
    use super::normalize_mdns_wire_response;

    fn mdns_response_with_flags(id: u16, flags: u16) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(64);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 1]);
        out.extend_from_slice(&[
            7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0,
        ]);
        out.extend_from_slice(&[0, 1, 0x80, 0x01]);
        out.extend_from_slice(&[
            0xc0, 0x0c, 0, 1, 0x80, 0x01, 0, 0, 0, 60, 0, 4, 192, 0, 2, 44,
        ]);
        out.extend_from_slice(&[0, 0, 41, 0x80, 0x00, 0, 0, 0, 0, 0, 0]);
        out
    }

    #[test]
    fn nonzero_rcode_response_is_rejected_for_silent_ignore() {
        let expected_id: u16 = 0x1234;
        for rx_id in [0_u16, expected_id] {
            for rcode in [1_u16, 2, 3, 5, 15] {
                let raw = mdns_response_with_flags(rx_id, 0x8420_u16 | rcode);
                assert!(
                    normalize_mdns_wire_response(&raw, expected_id).is_err(),
                    "nonzero-rcode-must-be-silently-ignored"
                );
            }
        }
    }

    #[test]
    fn zero_rcode_response_normalizes_classes_and_clears_ad() {
        let expected_id: u16 = 0x1234;
        for (rx_id, base_flags) in [(0_u16, 0x8420_u16), (expected_id, 0x8400_u16)] {
            let raw = mdns_response_with_flags(rx_id, base_flags);
            assert!(
                normalize_mdns_wire_response(&raw, expected_id).is_ok_and(|out| {
                    out.len() == 58
                        && u16::from_be_bytes([out[0], out[1]]) == expected_id
                        && (out[3] & 0x20) == 0
                        && u16::from_be_bytes([out[29], out[30]]) == 1
                        && u16::from_be_bytes([out[35], out[36]]) == 1
                        && u16::from_be_bytes([out[50], out[51]]) == 0x8000
                        && [out[43], out[44], out[45], out[46]] == [192, 0, 2, 44]
                }),
                "zero-rcode mDNS response normalization mismatch"
            );
        }
    }
}
