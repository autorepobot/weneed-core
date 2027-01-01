// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! SOCKS5 RFC 1928 §7 `UDP ASSOCIATE` and `sing-uot` (v1/v2) server relay for SOCKS5 & Mixed
//! inbounds, powered by the unified server-side [`crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use std::collections::{HashMap, HashSet};
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use std::io;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use std::time::Duration;

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use tokio::io::AsyncReadExt;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use tokio::net::UdpSocket;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use weneed_config_adapter::NativeTunUdpNatPlan;
use weneed_config_adapter::SocksInboundPlan;
use weneed_reality_server_flight::CancellationToken;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use weneed_routing_core::{Destination, DomainName, Host, InboundIdentity, InboundProtocol, Network};
use weneed_socks_wire::SocksReplyCode;

use super::bind_handshake::{
    DynReportObserver, DynSocksControlDispatcher, SocksNonConnectContext, SocksNonConnectOutcome,
    SocksReplyContext, commit_reply_io_dyn,
};
use super::policy_session::NativeReport;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use crate::adaptive_udp_nat_pool::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, MAX_UDP_PAYLOAD_LEN, reserve_inbound_udp_nat_session,
};
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use crate::anytls_uot::{
    TokioUotIo, UotAsyncWrite as _, UotLengthReader, UotMultiReader, decode_socks5_addr_async,
    encode_addr_parser_dest,
};
use weneed_platform_net::connection_budget::StreamBudget;
use crate::http_proxy_inbound::InboundClientIo;
use crate::native_socks_transport::{NativeFrontendReport, NativeTcpDispatcher};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::SocksReplyVersion;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
use weneed_routing_core::InboundPrincipal;
use crate::PendingSocksConnect;

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
const DEFAULT_SOCKS_UDP_IDLE_TIMEOUT: Duration = crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT;

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
fn bind_socks_udp_socket(
    bind_ip: IpAddr,
    port_ranges: Option<&[(u16, u16)]>,
    socket_options: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns: Option<&Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>,
) -> io::Result<UdpSocket> {
    let bind_one = |port: u16| -> io::Result<UdpSocket> {
        let std_udp = weneed_platform_net::listener_socket::bind_configured_temp_udp_socket(
            SocketAddr::new(bind_ip, port),
            socket_options,
            #[cfg(target_os = "linux")]
            netns,
        )?;
        UdpSocket::from_std(std_udp)
    };
    let Some(ranges) = port_ranges.filter(|r| !r.is_empty()) else {
        return bind_one(0);
    };
    let mut last_err = io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no SOCKS5 UDP port range available",
    );
    for &(from, to) in ranges {
        for port in from..=to {
            match bind_one(port) {
                Ok(sock) => return Ok(sock),
                Err(err) => last_err = err,
            }
        }
    }
    Err(last_err)
}

/// An empty datagram is valid once a source is known. It cannot claim an
/// unbound association on behalf of a different process on the same host.
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
fn accept_peer_datagram<'a>(
    expected_ip: IpAddr,
    locked: &mut Option<SocketAddr>,
    peer: SocketAddr,
    packet: &'a [u8],
) -> Option<(Destination, &'a [u8])> {
    if peer.ip() != expected_ip || locked.is_some_and(|addr| addr != peer) {
        return None;
    }
    let (dest, payload) = decode_socks5_udp_datagram(packet)?;
    if payload.len() > MAX_UDP_PAYLOAD_LEN || (payload.is_empty() && locked.is_none()) {
        return None;
    }
    *locked = Some(peer);
    Some((dest, payload))
}

/// Decodes one RFC 1928 §7 SOCKS5 UDP datagram (`RSV(2) + FRAG(1) + ATYP + DST.ADDR + DST.PORT + DATA`).
/// Returns `None` if malformed, fragmented (`FRAG != 0`), or zero port.
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
fn decode_socks5_udp_datagram(packet: &[u8]) -> Option<(Destination, &[u8])> {
    let (&[0, 0, 0, atyp], rest) = packet.split_first_chunk::<4>()? else {
        return None;
    };
    match atyp {
        1 => {
            let (&[a, b, c, d, p0, p1], payload) = rest.split_first_chunk::<6>()?;
            let port = u16::from_be_bytes([p0, p1]);
            if port == 0 {
                return None;
            }
            let ip = Ipv4Addr::new(a, b, c, d);
            Some((
                Destination::new(Network::Udp, Host::Ip(IpAddr::V4(ip)), port),
                payload,
            ))
        }
        3 => {
            let (&len_byte, after_len) = rest.split_first()?;
            let len = usize::from(len_byte);
            if len == 0 {
                return None;
            }
            let (domain_bytes, after_domain) = after_len.split_at_checked(len)?;
            let (&[p0, p1], payload) = after_domain.split_first_chunk::<2>()?;
            let domain_str = std::str::from_utf8(domain_bytes).ok()?;
            let port = u16::from_be_bytes([p0, p1]);
            if port == 0 {
                return None;
            }
            let host = if let Ok(ip) = domain_str.parse::<IpAddr>() {
                Host::Ip(ip.to_canonical())
            } else {
                Host::Domain(DomainName::new(domain_str.to_owned()).ok()?)
            };
            Some((Destination::new(Network::Udp, host, port), payload))
        }
        4 => {
            let (ip_bytes, after_ip) = rest.split_first_chunk::<16>()?;
            let (&[p0, p1], payload) = after_ip.split_first_chunk::<2>()?;
            let ip = Ipv6Addr::from(*ip_bytes);
            let port = u16::from_be_bytes([p0, p1]);
            if port == 0 {
                return None;
            }
            Some((
                Destination::new(Network::Udp, Host::Ip(IpAddr::V6(ip).to_canonical()), port),
                payload,
            ))
        }
        _ => None,
    }
}

/// Encodes one RFC 1928 §7 SOCKS5 UDP datagram header + payload.
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
fn encode_socks5_udp_datagram(source: &Destination, payload: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    out.extend_from_slice(&[0u8, 0u8, 0u8]);
    match source.host() {
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Host::Domain(dom) => {
            let bytes = dom.as_str().as_bytes();
            let Ok(len) = u8::try_from(bytes.len()) else {
                return false;
            };
            if len == 0 {
                return false;
            }
            out.push(3);
            out.push(len);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(payload);
    true
}

/// Serves RFC 1928 §7 SOCKS5 `UDP ASSOCIATE` (`CMD = 0x03`) over [`AdaptiveUdpNatPool`].
#[allow(
    clippy::too_many_lines,
    reason = "SOCKS5 UDP ASSOCIATE manages admission, UDP socket binding, NAT pool relay, and stats accounting in one session loop"
)]
pub(super) async fn serve_socks_udp_associate_io(
    mut socket: InboundClientIo,
    pending: PendingSocksConnect,
    plan: &SocksInboundPlan,
    ctx: SocksNonConnectContext<'_>,
    report: &mut dyn DynReportObserver,
) -> Result<SocksNonConnectOutcome, AsyncSocksSessionError> {
    let SocksNonConnectContext {
        local_addr,
        dispatcher,
        inbound_tag,
        inbound_protocol,
        authed_username,
        user_policy_name,
        admitted_policy,
        reply: reply_ctx,
        streams,
    } = ctx;
    let SocksReplyContext {
        deadline,
        admitted_at,
        cancellation,
        observer,
    } = reply_ctx;
    let _ = (deadline, admitted_at, cancellation, observer);
    #[cfg(not(any(feature = "udp-relay", feature = "experimental-vless-raw-async")))]
    {
        let _ = (
            pending,
            plan,
            dispatcher,
            inbound_tag,
            inbound_protocol,
            authed_username,
            user_policy_name,
            admitted_policy,
            streams,
        );
        return if commit_reply_io_dyn(
            &mut socket,
            local_addr,
            SocksReplyVersion::V5,
            SocksReplyCode::CommandNotSupported,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(SocksNonConnectOutcome::Blocked)
        } else {
            Ok(SocksNonConnectOutcome::Cancelled)
        };
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    {
        let Some(udp_dispatcher) = dispatcher.dyn_udp_dispatcher() else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::CommandNotSupported,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        let Ok(_stream_permit) = streams.reserve() else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::GeneralFailure,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        let is_verified_unix_local = matches!(
            socket.endpoint().provenance,
            weneed_stream_transport::proxy_protocol::ClientProvenance::UnixLocal { verified_fs: true }
        );
        let verified_client = if let Some(client) = socket.verified_client() {
            client
        } else if is_verified_unix_local {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        } else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::ConnectionNotAllowed,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        let nat_plan = plan.udp_nat();
        let resource_budgets = dispatcher.dyn_resource_budgets();
        let tag_for_budget = inbound_tag.unwrap_or("socks");
        let Ok(session_permit) =
            reserve_inbound_udp_nat_session(resource_budgets.as_ref(), tag_for_budget, nat_plan)
        else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::GeneralFailure,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        let bind_ip = if is_verified_unix_local {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            let ip = local_addr.ip().to_canonical();
            if ip.is_unspecified() {
                if verified_client.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                } else {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                }
            } else {
                ip
            }
        };

        let Some(socket_opts) = socket.endpoint().physical_socket_options().cloned() else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::ConnectionNotAllowed,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };
        #[cfg(target_os = "linux")]
        let physical_netns = socket.endpoint().physical_netns().cloned();

        let Ok(client_udp) = bind_socks_udp_socket(
            bind_ip,
            plan.udp_port_ranges(),
            &socket_opts,
            #[cfg(target_os = "linux")]
            physical_netns.as_ref(),
        ) else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::GeneralFailure,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };
        let Ok(bound_addr) = client_udp.local_addr() else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::GeneralFailure,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };
        let committed = match plan.udp_advertise_host() {
            Some(weneed_config_adapter::AddressPlan::Domain(domain)) => {
                let Some(reply_bytes) = weneed_socks_wire::encode_connect_reply_domain(
                    SocksReplyCode::Succeeded,
                    domain,
                    bound_addr.port(),
                ) else {
                    return if commit_reply_io_dyn(
                        &mut socket,
                        local_addr,
                        SocksReplyVersion::V5,
                        SocksReplyCode::GeneralFailure,
                        reply_ctx,
                        report,
                    )
                    .await?
                    {
                        Ok(SocksNonConnectOutcome::Blocked)
                    } else {
                        Ok(SocksNonConnectOutcome::Cancelled)
                    };
                };
                super::bind_handshake::commit_reply_bytes_io_dyn(
                    &mut socket,
                    &reply_bytes,
                    SocksReplyCode::Succeeded,
                    reply_ctx,
                    report,
                )
                .await?
            }
            Some(weneed_config_adapter::AddressPlan::Ip(ip)) => {
                let advertise_addr = SocketAddr::new(ip.to_canonical(), bound_addr.port());
                commit_reply_io_dyn(
                    &mut socket,
                    advertise_addr,
                    SocksReplyVersion::V5,
                    SocksReplyCode::Succeeded,
                    reply_ctx,
                    report,
                )
                .await?
            }
            None => {
                let advertise_addr =
                    SocketAddr::new(bound_addr.ip().to_canonical(), bound_addr.port());
                commit_reply_io_dyn(
                    &mut socket,
                    advertise_addr,
                    SocksReplyVersion::V5,
                    SocksReplyCode::Succeeded,
                    reply_ctx,
                    report,
                )
                .await?
            }
        };
        if !committed {
            return Ok(SocksNonConnectOutcome::Cancelled);
        }

        let expected_client_ip = verified_client.ip().to_canonical();
        let mut locked_client: Option<SocketAddr> = if pending.port() != 0 {
            match pending.host() {
                crate::SocksConnectHost::Ip(ip) if !ip.is_unspecified() => {
                    let canon = ip.to_canonical();
                    if expected_client_ip == canon {
                        Some(SocketAddr::new(canon, pending.port()))
                    } else {
                        None
                    }
                }
                _ => Some(SocketAddr::new(expected_client_ip, pending.port())),
            }
        } else {
            None
        };

        let udp_idle_base = dispatcher
            .dyn_effective_stream_timeouts(inbound_tag, user_policy_name, None)
            .map_or(Some(DEFAULT_SOCKS_UDP_IDLE_TIMEOUT), |t| t.udp_idle);
        let rate_limiter = admitted_policy
            .as_ref()
            .and_then(|p| p.rate_limiter().cloned());
        let policy_watch = admitted_policy
            .as_ref()
            .map(crate::AdmittedPolicySession::watch);
        let udp_user = InboundPrincipal::username(authed_username.map(Box::from));

        let (pool, mut reply_rx) = AdaptiveUdpNatPool::new(
            AdaptiveUdpNatConfig::new(
                udp_dispatcher,
                resource_budgets,
                pending.inbound().cloned(),
                socket.verified_client(),
                None,
                udp_user,
                nat_plan,
                cancellation.clone(),
            )
            .with_source_rewritten(socket.endpoint().is_source_rewritten())
            .with_local_addr(Some(socket.socket_local_addr()))
            .with_capture_domain(socket.endpoint().netns_capture_domain())
            .with_session_permit(session_permit)
            .with_dns_hijack(dispatcher.dyn_dns_hijack())
            .with_rate_limiter(rate_limiter)
            .with_udp_idle_policy(udp_idle_base, None),
        );

        let mut udp_buf = vec![0u8; MAX_UDP_PAYLOAD_LEN + 300];
        let mut out_buf = Vec::with_capacity(2048);
        let mut ctrl_buf = [0u8; 64];
        let mut up_totals: HashMap<usize, u64> = HashMap::new();
        let mut down_totals: HashMap<usize, u64> = HashMap::new();
        let mut was_cancelled = false;

        loop {
            let bucket_idle_deadline = pool.next_bucket_idle_deadline();
            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    was_cancelled = true;
                    break;
                }
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => {
                    break;
                }
                ctrl = socket.read(&mut ctrl_buf) => {
                    match ctrl {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                () = crate::connection_policy::sleep_until_optional(bucket_idle_deadline) => {
                    pool.evict_idle_by_policy().await;
                }
                pkt = client_udp.recv_from(&mut udp_buf) => {
                    let (n, raw_peer) = match pkt {
                        Ok(v) => v,
                        Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset) => continue,
                        Err(_) => break,
                    };
                    let peer = SocketAddr::new(raw_peer.ip().to_canonical(), raw_peer.port());
                    let Some(raw_packet) = udp_buf.get(..n) else {
                        continue;
                    };
                    let Some((dest, payload)) = accept_peer_datagram(
                        expected_client_ip, &mut locked_client, peer, raw_packet,
                    ) else {
                        continue;
                    };
                    let payload_len = payload.len() as u64;
                    if let Ok(outcome) = pool.send_to(dest, payload.to_vec()).await
                        && !outcome.blocked
                    {
                        *up_totals.entry(outcome.outbound_index).or_insert(0) += payload_len;
                    }
                }
                dn = reply_rx.recv() => {
                    let Some(reply) = dn else { break };
                    let Some(client_peer) = locked_client else { continue };
                    if !encode_socks5_udp_datagram(&reply.source, &reply.payload, &mut out_buf) {
                        continue;
                    }
                    if client_udp.send_to(&out_buf, client_peer).await.is_ok() {
                        *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                    }
                }
            }
        }

        pool.close().await;
        record_socks_udp_stats(
            dispatcher,
            inbound_tag,
            inbound_protocol,
            authed_username,
            &up_totals,
            &down_totals,
            report,
        );
        let _ = admitted_policy;
        if was_cancelled {
            Ok(SocksNonConnectOutcome::Cancelled)
        } else {
            Ok(SocksNonConnectOutcome::Completed)
        }
    }
}

/// Shared session context for Mixed HTTP `sing-uot` relay entry points.
pub struct HttpSingUotContext<'a> {
    pub initial_payload: Vec<u8>,
    pub is_v2: bool,
    pub nat_plan: weneed_config_adapter::NativeTunUdpNatPlan,
    pub inbound_identity: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub inbound_tag: Option<&'a str>,
    pub inbound_protocol: Option<weneed_routing_core::InboundProtocol>,
    pub verified_client: Option<SocketAddr>,
    pub authed_username: Option<&'a str>,
    pub user_policy_name: Option<&'a str>,
    pub admitted_policy: Option<crate::AdmittedPolicySession>,
    pub deadline: Instant,
    pub cancellation: &'a CancellationToken,
    pub streams: &'a StreamBudget,
}

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
struct SingUotRelayContext<'a> {
    initial_payload: Vec<u8>,
    is_v2: bool,
    nat_plan: NativeTunUdpNatPlan,
    udp_dispatcher: Arc<dyn crate::udp_hooks::UdpDispatcher>,
    resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    session_permit: Option<weneed_platform_net::connection_budget::InboundUdpSessionPermit>,
    inbound_identity: Option<Arc<InboundIdentity>>,
    inbound_tag: Option<&'a str>,
    inbound_protocol: Option<InboundProtocol>,
    verified_client: Option<SocketAddr>,
    authed_username: Option<&'a str>,
    user_policy_name: Option<&'a str>,
    admitted_policy: Option<crate::AdmittedPolicySession>,
    deadline: Instant,
    cancellation: &'a CancellationToken,
}

/// Serves SOCKS5 `CONNECT sp.v2.udp-over-tcp.arpa` / `sp.udp-over-tcp.arpa` (`sing-uot`)
/// over [`AdaptiveUdpNatPool`].
#[allow(
    clippy::too_many_lines,
    reason = "sing-uot admission and SOCKS5 reply commitment carry explicit session budgets, identity, and policy handles"
)]
pub(super) async fn serve_socks_sing_uot_io(
    mut socket: InboundClientIo,
    pending: PendingSocksConnect,
    is_v2: bool,
    plan: &SocksInboundPlan,
    ctx: SocksNonConnectContext<'_>,
    report: &mut dyn DynReportObserver,
) -> Result<SocksNonConnectOutcome, AsyncSocksSessionError> {
    let SocksNonConnectContext {
        local_addr,
        dispatcher,
        inbound_tag,
        inbound_protocol,
        authed_username,
        user_policy_name,
        admitted_policy,
        reply: reply_ctx,
        streams,
    } = ctx;
    let SocksReplyContext {
        deadline,
        cancellation,
        ..
    } = reply_ctx;
    #[cfg(not(any(feature = "udp-relay", feature = "experimental-vless-raw-async")))]
    {
        let _ = (
            pending,
            is_v2,
            plan,
            dispatcher,
            inbound_tag,
            inbound_protocol,
            authed_username,
            user_policy_name,
            admitted_policy,
            deadline,
            cancellation,
            streams,
        );
        return if commit_reply_io_dyn(
            &mut socket,
            local_addr,
            SocksReplyVersion::V5,
            SocksReplyCode::ConnectionNotAllowed,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(SocksNonConnectOutcome::Blocked)
        } else {
            Ok(SocksNonConnectOutcome::Cancelled)
        };
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    {
        let Some(udp_dispatcher) = dispatcher.dyn_udp_dispatcher() else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::ConnectionNotAllowed,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        let Ok(_stream_permit) = streams.reserve() else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::GeneralFailure,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        let nat_plan = plan.udp_nat();
        let resource_budgets = dispatcher.dyn_resource_budgets();
        let tag_for_budget = inbound_tag.unwrap_or("socks");
        let Ok(session_permit) =
            reserve_inbound_udp_nat_session(resource_budgets.as_ref(), tag_for_budget, nat_plan)
        else {
            return if commit_reply_io_dyn(
                &mut socket,
                local_addr,
                SocksReplyVersion::V5,
                SocksReplyCode::GeneralFailure,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(SocksNonConnectOutcome::Blocked)
            } else {
                Ok(SocksNonConnectOutcome::Cancelled)
            };
        };

        if !commit_reply_io_dyn(
            &mut socket,
            local_addr,
            SocksReplyVersion::V5,
            SocksReplyCode::Succeeded,
            reply_ctx,
            report,
        )
        .await?
        {
            return Ok(SocksNonConnectOutcome::Cancelled);
        }

        let verified_client = socket.verified_client();
        let inbound_identity = pending.inbound().cloned();
        let (_, _, initial_payload) = pending.into_parts();
        run_sing_uot_relay_io(
            socket,
            SingUotRelayContext {
                initial_payload,
                is_v2,
                nat_plan,
                udp_dispatcher,
                resource_budgets,
                session_permit,
                inbound_identity,
                inbound_tag,
                inbound_protocol,
                verified_client,
                authed_username,
                user_policy_name,
                admitted_policy,
                deadline,
                cancellation,
            },
            dispatcher,
            report,
        )
        .await
    }
}

/// Serves Mixed HTTP `CONNECT sp.v2.udp-over-tcp.arpa` / `sp.udp-over-tcp.arpa` (`sing-uot`)
/// after HTTP `200 Connection Established` has been written, powered by [`AdaptiveUdpNatPool`].
///
/// # Errors
///
/// Returns [`AsyncSocksSessionError`] if the underlying `sing-uot` relay encounters a fatal session error.
pub async fn serve_http_sing_uot_io<D>(
    socket: InboundClientIo,
    ctx: HttpSingUotContext<'_>,
    dispatcher: &D,
    report: &mut NativeReport<D>,
) -> Result<<NativeReport<D> as NativeFrontendReport>::End, AsyncSocksSessionError>
where
    D: NativeTcpDispatcher + ?Sized,
{
    serve_http_sing_uot_io_dyn(socket, ctx, &dispatcher, report)
        .await
        .map(SocksNonConnectOutcome::into_end::<NativeReport<D>>)
}

async fn serve_http_sing_uot_io_dyn(
    socket: InboundClientIo,
    ctx: HttpSingUotContext<'_>,
    dispatcher: &dyn DynSocksControlDispatcher,
    report: &mut dyn DynReportObserver,
) -> Result<SocksNonConnectOutcome, AsyncSocksSessionError> {
    #[cfg(not(any(feature = "udp-relay", feature = "experimental-vless-raw-async")))]
    {
        let _ = (socket, ctx, dispatcher, report);
        return Ok(SocksNonConnectOutcome::Blocked);
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    {
        let HttpSingUotContext {
            initial_payload,
            is_v2,
            nat_plan,
            inbound_identity,
            inbound_tag,
            inbound_protocol,
            verified_client,
            authed_username,
            user_policy_name,
            admitted_policy,
            deadline,
            cancellation,
            streams,
        } = ctx;
        let Some(udp_dispatcher) = dispatcher.dyn_udp_dispatcher() else {
            return Ok(SocksNonConnectOutcome::Blocked);
        };
        let Ok(_stream_permit) = streams.reserve() else {
            return Ok(SocksNonConnectOutcome::Blocked);
        };
        let resource_budgets = dispatcher.dyn_resource_budgets();
        let tag_for_budget = inbound_tag.unwrap_or("mixed");
        let Ok(session_permit) =
            reserve_inbound_udp_nat_session(resource_budgets.as_ref(), tag_for_budget, nat_plan)
        else {
            return Ok(SocksNonConnectOutcome::Blocked);
        };
        run_sing_uot_relay_io(
            socket,
            SingUotRelayContext {
                initial_payload,
                is_v2,
                nat_plan,
                udp_dispatcher,
                resource_budgets,
                session_permit,
                inbound_identity,
                inbound_tag,
                inbound_protocol,
                verified_client,
                authed_username,
                user_policy_name,
                admitted_policy,
                deadline,
                cancellation,
            },
            dispatcher,
            report,
        )
        .await
    }
}

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
#[allow(
    clippy::too_many_lines,
    reason = "sing-uot v1/v2 bidirectional relay owns NAT pool, idle timer, policy watch, and stats accounting"
)]
async fn run_sing_uot_relay_io(
    socket: InboundClientIo,
    ctx: SingUotRelayContext<'_>,
    dispatcher: &dyn DynSocksControlDispatcher,
    report: &mut dyn DynReportObserver,
) -> Result<SocksNonConnectOutcome, AsyncSocksSessionError> {
    let SingUotRelayContext {
        initial_payload,
        is_v2,
        nat_plan,
        udp_dispatcher,
        resource_budgets,
        session_permit,
        inbound_identity,
        inbound_tag,
        inbound_protocol,
        verified_client,
        authed_username,
        user_policy_name,
        admitted_policy,
        deadline,
        cancellation,
    } = ctx;
    let source_rewritten = socket.endpoint().is_source_rewritten();
    let capture_domain = socket.endpoint().netns_capture_domain();
    let local_addr = socket.socket_local_addr();
    let (rd_raw, wr_raw) = tokio::io::split(socket);
    let mut rd = AsyncReadExt::chain(io::Cursor::new(initial_payload), rd_raw);
    let mut uot_wr = TokioUotIo(wr_raw);

    let connect_target: Option<Destination> = if is_v2 {
        let mut is_connect_buf = [0u8; 1];
        let flag_res = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(SocksNonConnectOutcome::Cancelled),
            res = tokio::time::timeout_at(deadline.into(), rd.read_exact(&mut is_connect_buf)) => res,
        };
        let Ok(Ok(_)) = flag_res else {
            return Ok(SocksNonConnectOutcome::Completed);
        };
        let addr_res = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(SocksNonConnectOutcome::Cancelled),
            res = tokio::time::timeout_at(deadline.into(), decode_socks5_addr_async(&mut rd)) => res,
        };
        let Ok(Ok(mut dest)) = addr_res else {
            return Ok(SocksNonConnectOutcome::Completed);
        };
        if is_connect_buf[0] == 0x01 {
            if dest.port() == 0 {
                return Ok(SocksNonConnectOutcome::Completed);
            }
            if let Host::Domain(dom) = dest.host()
                && let Ok(ip) = dom.as_str().parse::<IpAddr>()
            {
                dest = Destination::new(Network::Udp, Host::Ip(ip.to_canonical()), dest.port());
            }
            Some(dest)
        } else if is_connect_buf[0] == 0x00 {
            None
        } else {
            return Ok(SocksNonConnectOutcome::Completed);
        }
    } else {
        None
    };

    let udp_idle_base = dispatcher
        .dyn_effective_stream_timeouts(inbound_tag, user_policy_name, None)
        .map_or(Some(DEFAULT_SOCKS_UDP_IDLE_TIMEOUT), |t| t.udp_idle);
    let rate_limiter = admitted_policy
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let policy_watch = admitted_policy
        .as_ref()
        .map(crate::AdmittedPolicySession::watch);
    let udp_user = InboundPrincipal::username(authed_username.map(Box::from));
    let (pool, mut reply_rx) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            udp_dispatcher,
            resource_budgets,
            inbound_identity,
            verified_client,
            None,
            udp_user,
            nat_plan,
            cancellation.clone(),
        )
        .with_source_rewritten(source_rewritten)
        .with_local_addr(Some(local_addr))
        .with_capture_domain(capture_domain)
        .with_session_permit(session_permit)
        .with_dns_hijack(dispatcher.dyn_dns_hijack())
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );

    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();
    let mut was_cancelled = false;

    if let Some(fixed_target) = connect_target {
        let mut uot_rd = UotLengthReader::new(TokioUotIo(rd));
        let mut framed = Vec::with_capacity(2048);
        loop {
            let idle_deadline = pool.next_policy_idle_deadline();
            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    was_cancelled = true;
                    break;
                }
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => break,
                () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                    pool.evict_idle_by_policy().await;
                    if pool.is_session_idle_expired() {
                        break;
                    }
                }
                pkt = uot_rd.recv() => {
                    let Ok(data) = pkt else { break };
                    // A complete length prefix can describe an empty datagram.
                    // The established stream already identifies the sender.
                    if data.len() > MAX_UDP_PAYLOAD_LEN {
                        continue;
                    }
                    let plen = data.len() as u64;
                    if let Ok(outcome) = pool.send_to(fixed_target.clone(), data).await
                        && !outcome.blocked
                    {
                        *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                    }
                }
                dn = reply_rx.recv() => {
                    let Some(reply) = dn else { break };
                    let Ok(len) = u16::try_from(reply.payload.len()) else { continue };
                    framed.clear();
                    framed.extend_from_slice(&len.to_be_bytes());
                    framed.extend_from_slice(&reply.payload);
                    if uot_wr.uot_write_all(&framed).await.is_err() {
                        break;
                    }
                    *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                }
            }
        }
    } else {
        let mut uot_rd = UotMultiReader::new(TokioUotIo(rd));
        let mut framed = Vec::with_capacity(2048);
        loop {
            let idle_deadline = pool.next_policy_idle_deadline();
            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    was_cancelled = true;
                    break;
                }
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => break,
                () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                    pool.evict_idle_by_policy().await;
                    if pool.is_session_idle_expired() {
                        break;
                    }
                }
                pkt = uot_rd.recv() => {
                    let Ok((mut dst, data)) = pkt else { break };
                    if dst.port() == 0 || data.len() > MAX_UDP_PAYLOAD_LEN {
                        continue;
                    }
                    if let Host::Domain(dom) = dst.host()
                        && let Ok(ip) = dom.as_str().parse::<IpAddr>()
                    {
                        dst = Destination::new(Network::Udp, Host::Ip(ip.to_canonical()), dst.port());
                    }
                    let plen = data.len() as u64;
                    if let Ok(outcome) = pool.send_to(dst, data).await
                        && !outcome.blocked
                    {
                        *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                    }
                }
                dn = reply_rx.recv() => {
                    let Some(reply) = dn else { break };
                    let Ok(len) = u16::try_from(reply.payload.len()) else { continue };
                    framed.clear();
                    if encode_addr_parser_dest(&mut framed, &reply.source).is_err() {
                        continue;
                    }
                    framed.extend_from_slice(&len.to_be_bytes());
                    framed.extend_from_slice(&reply.payload);
                    if uot_wr.uot_write_all(&framed).await.is_err() {
                        break;
                    }
                    *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                }
            }
        }
    }

    pool.close().await;
    let _ = uot_wr.uot_close().await;
    record_socks_udp_stats(
        dispatcher,
        inbound_tag,
        inbound_protocol,
        authed_username,
        &up_totals,
        &down_totals,
        report,
    );
    let _ = admitted_policy;
    if was_cancelled {
        Ok(SocksNonConnectOutcome::Cancelled)
    } else {
        Ok(SocksNonConnectOutcome::Completed)
    }
}

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
fn record_socks_udp_stats(
    dispatcher: &dyn DynSocksControlDispatcher,
    inbound_tag: Option<&str>,
    inbound_protocol: Option<InboundProtocol>,
    authed_username: Option<&str>,
    up_totals: &HashMap<usize, u64>,
    down_totals: &HashMap<usize, u64>,
    report: &mut dyn DynReportObserver,
) {
    let mut total_up = 0u64;
    let mut total_down = 0u64;
    let mut all_outbounds: HashSet<usize> = up_totals.keys().copied().collect();
    all_outbounds.extend(down_totals.keys().copied());
    let stats_user = authed_username.map(|u| {
        crate::stats_hooks::stats_user_for_inbound(inbound_protocol, u).account_id()
    });
    for idx in all_outbounds {
        let up = up_totals.get(&idx).copied().unwrap_or(0);
        let down = down_totals.get(&idx).copied().unwrap_or(0);
        total_up += up;
        total_down += down;
        if let Some(stats) = dispatcher.dyn_stats_collector() {
            let outbound_tag = dispatcher.dyn_outbound_tag(idx);
            stats.record_bytes(
                inbound_tag,
                outbound_tag,
                stats_user.as_deref(),
                up,
                down,
            );
        }
    }
    report.dyn_counters_mut().uplink.committed_bytes += total_up;
    report.dyn_counters_mut().downlink.committed_bytes += total_down;
}

#[cfg(all(test, any(feature = "udp-relay", feature = "experimental-vless-raw-async")))]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use tokio::io::AsyncReadExt;

    #[test]
    fn empty_payload_cannot_claim_or_move_the_udp_peer_lock() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let peer = SocketAddr::new(ip, 39100);
        let other = SocketAddr::new(ip, 39101);
        let foreign = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 39100);
        let datagram = [0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 7];
        let empty = &datagram[..10];
        let mut locked = None;
        assert!(accept_peer_datagram(ip, &mut locked, foreign, &datagram).is_none());
        assert!(accept_peer_datagram(ip, &mut locked, other, empty).is_none());
        assert!(accept_peer_datagram(ip, &mut locked, other, &empty[..9]).is_none());
        assert!(locked.is_none());
        assert!(accept_peer_datagram(ip, &mut locked, peer, &datagram).is_some());
        assert_eq!(locked, Some(peer));
        assert!(accept_peer_datagram(ip, &mut locked, other, &datagram).is_none());
        assert!(accept_peer_datagram(ip, &mut locked, other, empty).is_none());
        assert!(accept_peer_datagram(ip, &mut locked, peer, empty).is_some());
        assert_eq!(locked, Some(peer));
    }

    struct DummyUdpDispatcher;
    impl crate::udp_hooks::UdpDispatcher for DummyUdpDispatcher {
        fn open_destination<'a>(
            &'a self,
            _req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> crate::native_socks_transport::NativeFuture<
            'a,
            Result<crate::udp_hooks::UdpOpen, crate::udp_hooks::UdpDispatchError>,
        > {
            Box::pin(async { Err(crate::udp_hooks::UdpDispatchError::Unsupported) })
        }
    }

    struct DummySocksDispatcher {
        udp: Arc<dyn crate::udp_hooks::UdpDispatcher>,
    }

    impl DynSocksControlDispatcher for DummySocksDispatcher {
        fn dyn_resolve_bind_domain<'a>(
            &'a self,
            _domain: &'a weneed_routing_core::DomainName,
            _deadline: Instant,
            _cancellation: &'a CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, crate::TcpDispatchError>> + Send + 'a>> {
            Box::pin(async { Err(crate::TcpDispatchError::Internal) })
        }
        fn dyn_bind_wait_timeout(&self, _: Option<&str>, _: Option<&str>) -> Duration {
            Duration::from_secs(5)
        }
        fn dyn_inbound_handshake_timeout(&self, _: Option<&str>) -> Option<Duration> {
            Some(Duration::from_secs(5))
        }
        fn dyn_effective_stream_timeouts(
            &self,
            _: Option<&str>,
            _: Option<&str>,
            _: Option<usize>,
        ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
            None
        }
        fn dyn_live_conn_counters(
            &self,
            _: Option<usize>,
        ) -> Option<crate::stats_hooks::ActiveConnectionCounters> {
            None
        }
        fn dyn_stats_collector(&self) -> Option<crate::stats_hooks::DynStatsCollector> {
            None
        }
        fn dyn_outbound_tag(&self, _: usize) -> Option<&str> {
            None
        }
        fn dyn_udp_dispatcher(&self) -> Option<Arc<dyn crate::udp_hooks::UdpDispatcher>> {
            Some(Arc::clone(&self.udp))
        }
        fn dyn_resource_budgets(&self) -> Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>> {
            None
        }
        fn dyn_dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
            None
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn socks5_udp_associate_rejects_unverified_proxy_with_0x02() {
        let json = r#"{
            "inbound": [
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080, "acceptProxyProtocol": true, "allowUntrustedProxyProtocol": true},
                    "settings": {"udpRelay": true}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let config = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let socks_plan = config.inbounds()[0].socks().expect("socks inbound plan");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let mut client = client_res.unwrap();
        let (server_stream, peer_addr) = accept_res.unwrap();
        let local_addr = server_stream.local_addr().unwrap();

        let mut endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, peer_addr);
        endpoint.provenance = weneed_stream_transport::proxy_protocol::ClientProvenance::UnverifiedProxy;
        let inbound_io = InboundClientIo::from_plain_with_context(server_stream, Vec::new(), endpoint);

        let pending = PendingSocksConnect::new_udp_associate(
            crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            0,
            Vec::new(),
        );
        let dispatcher = DummySocksDispatcher {
            udp: Arc::new(DummyUdpDispatcher),
        };
        let cancel = CancellationToken::new();
        let observer = crate::hooks::NullMuxObserver;
        let streams = StreamBudget::bounded(4);
        let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
        let now = Instant::now();

        let outcome = serve_socks_udp_associate_io(
            inbound_io,
            pending,
            socks_plan,
            SocksNonConnectContext {
                local_addr,
                dispatcher: &dispatcher,
                inbound_tag: Some("socks-in"),
                inbound_protocol: Some(InboundProtocol::Socks),
                authed_username: None,
                user_policy_name: None,
                admitted_policy: None,
                reply: SocksReplyContext {
                    deadline: now + Duration::from_secs(5),
                    admitted_at: now,
                    cancellation: &cancel,
                    observer: &observer,
                },
                streams: &streams,
            },
            &mut report,
        )
        .await
        .expect("UDP ASSOCIATE should send 0x02 reply cleanly");

        assert!(matches!(outcome, SocksNonConnectOutcome::Blocked));

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05, "SOCKS5 version");
        assert_eq!(
            reply[1],
            0x02,
            "unverified PROXY UNKNOWN/LOCAL must be rejected with 0x02 ConnectionNotAllowed"
        );
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Integration test covers all four UDP ASSOCIATE and BIND physical socketOptions inheritance cases"
    )]
    #[tokio::test(flavor = "current_thread")]
    async fn socks5_udp_associate_and_bind_inherit_socket_options_and_reject_missing_physical_domain() {
        let json = r#"{
            "inbound": [
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080},
                    "settings": {"udpRelay": true, "bind": {"enabled": true}}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let config = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let socks_plan = config.inbounds()[0].socks().expect("socks inbound plan");
        let dispatcher = DummySocksDispatcher {
            udp: Arc::new(DummyUdpDispatcher),
        };
        let observer = crate::hooks::NullMuxObserver;
        let streams = StreamBudget::bounded(4);

        // 1. Negative: UDP ASSOCIATE without physical socketOptions (e.g. pure internal detour) rejects with 0x02.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut client = client_res.unwrap();
            let (server_stream, peer_addr) = accept_res.unwrap();
            let local_addr = server_stream.local_addr().unwrap();
            let endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, peer_addr)
                .without_physical_socket_options();
            let inbound_io = InboundClientIo::from_plain_with_context(server_stream, Vec::new(), endpoint);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();
            let outcome = serve_socks_udp_associate_io(
                inbound_io,
                pending,
                socks_plan,
                SocksNonConnectContext {
                    local_addr,
                    dispatcher: &dispatcher,
                    inbound_tag: Some("socks-in"),
                    inbound_protocol: Some(InboundProtocol::Socks),
                    authed_username: None,
                    user_policy_name: None,
                    admitted_policy: None,
                    reply: SocksReplyContext {
                        deadline: now + Duration::from_secs(5),
                        admitted_at: now,
                        cancellation: &cancel,
                        observer: &observer,
                    },
                    streams: &streams,
                },
                &mut report,
            )
            .await
            .unwrap();
            assert!(matches!(outcome, SocksNonConnectOutcome::Blocked));
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x02, "missing physical socketOptions must reject UDP ASSOCIATE with 0x02");
        }

        // 2. Positive (inheritance verified via fail-closed netns): UDP ASSOCIATE passes inherited socketOptions into temp UDP bind.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut client = client_res.unwrap();
            let (server_stream, peer_addr) = accept_res.unwrap();
            let local_addr = server_stream.local_addr().unwrap();
            let opts = weneed_config_adapter::InboundSocketOptions {
                netns: Some("weneed-missing-ns".into()),
                ..weneed_config_adapter::InboundSocketOptions::default()
            };
            let endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, peer_addr)
                .with_physical_socket_options(opts);
            let inbound_io = InboundClientIo::from_plain_with_context(server_stream, Vec::new(), endpoint);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();
            let outcome = serve_socks_udp_associate_io(
                inbound_io,
                pending,
                socks_plan,
                SocksNonConnectContext {
                    local_addr,
                    dispatcher: &dispatcher,
                    inbound_tag: Some("socks-in"),
                    inbound_protocol: Some(InboundProtocol::Socks),
                    authed_username: None,
                    user_policy_name: None,
                    admitted_policy: None,
                    reply: SocksReplyContext {
                        deadline: now + Duration::from_secs(5),
                        admitted_at: now,
                        cancellation: &cancel,
                        observer: &observer,
                    },
                    streams: &streams,
                },
                &mut report,
            )
            .await
            .unwrap();
            assert!(matches!(outcome, SocksNonConnectOutcome::Blocked));
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x01, "inherited invalid netns must fail temp UDP bind with 0x01 GeneralFailure");
        }

        // 3. Negative: BIND without physical socketOptions rejects with 0x02 ConnectionNotAllowed.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut client = client_res.unwrap();
            let (server_stream, peer_addr) = accept_res.unwrap();
            let local_addr = server_stream.local_addr().unwrap();
            let endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, peer_addr)
                .without_physical_socket_options();
            let inbound_io = InboundClientIo::from_plain_with_context(server_stream, Vec::new(), endpoint);
            let pending = PendingSocksConnect::new_bind(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();
            let outcome = super::super::bind_handshake::serve_socks_bind_io(
                inbound_io,
                pending,
                socks_plan.bind(),
                SocksNonConnectContext {
                    local_addr,
                    dispatcher: &dispatcher,
                    inbound_tag: Some("socks-in"),
                    inbound_protocol: Some(InboundProtocol::Socks),
                    authed_username: None,
                    user_policy_name: None,
                    admitted_policy: None,
                    reply: SocksReplyContext {
                        deadline: now + Duration::from_secs(5),
                        admitted_at: now,
                        cancellation: &cancel,
                        observer: &observer,
                    },
                    streams: &streams,
                },
                &mut report,
            )
            .await
            .unwrap();
            assert!(matches!(outcome, SocksNonConnectOutcome::Blocked));
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x02, "missing physical socketOptions must reject BIND with 0x02");
        }

        // 4. Positive (inheritance verified via fail-closed netns + buffer bind): BIND passes inherited socketOptions into temp TCP listener.
        {
            let opts = weneed_config_adapter::InboundSocketOptions {
                rx_buffer_bytes: Some(131_072),
                tx_buffer_bytes: Some(131_072),
                ..weneed_config_adapter::InboundSocketOptions::default()
            };
            let bound = super::super::bind_handshake::bind_socks_listener(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                &[],
                &opts,
                #[cfg(target_os = "linux")]
                None,
            )
            .expect("BIND listener with inherited buffer options must succeed");
            let sock = socket2::SockRef::from(&bound);
            assert!(sock.recv_buffer_size().unwrap() >= 131_072);

            let bad_ns = weneed_config_adapter::InboundSocketOptions {
                netns: Some("weneed-missing-ns".into()),
                ..weneed_config_adapter::InboundSocketOptions::default()
            };
            assert!(
                super::super::bind_handshake::bind_socks_listener(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    &[],
                    &bad_ns,
                    #[cfg(target_os = "linux")]
                    None,
                )
                .is_err(),
                "BIND listener must inherit netns and fail closed when invalid"
            );
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Integration test exercises both domain and IP udpAdvertiseAddress reply encodings"
    )]
    #[tokio::test(flavor = "current_thread")]
    async fn socks5_udp_associate_advertises_domain_and_ip_hosts_from_plan() {
        let json = r#"{
            "inbound": [
                {
                    "tag": "socks-domain",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1081},
                    "settings": {"udpRelay": true, "udpAdvertiseAddress": "udp.relay.example"}
                },
                {
                    "tag": "socks-ip",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1082},
                    "settings": {"udpRelay": true, "udpAdvertiseAddress": "203.0.113.10"}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let config = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let domain_plan = config.inbounds()[0].socks().expect("domain socks plan");
        let ip_plan = config.inbounds()[1].socks().expect("ip socks plan");
        let dispatcher = DummySocksDispatcher {
            udp: Arc::new(DummyUdpDispatcher),
        };
        let observer = crate::hooks::NullMuxObserver;
        let streams = StreamBudget::bounded(4);

        // Positive 1: domain udpAdvertiseAddress replies with ATYP=0x03 + domain + bound UDP port.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut client = client_res.unwrap();
            let (server_stream, peer_addr) = accept_res.unwrap();
            let local_addr = server_stream.local_addr().unwrap();
            let inbound_io = InboundClientIo::from_plain(server_stream, local_addr, peer_addr);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let server_cancel = cancel.clone();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();

            let (client_reply, server_res) = tokio::join!(
                async {
                    let mut hdr = [0u8; 5];
                    client.read_exact(&mut hdr).await.unwrap();
                    let dlen = usize::from(hdr[4]);
                    let mut rest = vec![0u8; dlen + 2];
                    client.read_exact(&mut rest).await.unwrap();
                    drop(client);
                    (hdr, rest)
                },
                serve_socks_udp_associate_io(
                    inbound_io,
                    pending,
                    domain_plan,
                    SocksNonConnectContext {
                        local_addr,
                        dispatcher: &dispatcher,
                        inbound_tag: Some("socks-domain"),
                        inbound_protocol: Some(InboundProtocol::Socks),
                        authed_username: None,
                        user_policy_name: None,
                        admitted_policy: None,
                        reply: SocksReplyContext {
                            deadline: now + Duration::from_secs(5),
                            admitted_at: now,
                            cancellation: &server_cancel,
                            observer: &observer,
                        },
                        streams: &streams,
                    },
                    &mut report,
                )
            );
            assert!(server_res.is_ok());
            let (hdr, rest) = client_reply;
            assert_eq!(hdr[0], 0x05, "SOCKS5 version");
            assert_eq!(hdr[1], 0x00, "Succeeded");
            assert_eq!(hdr[2], 0x00, "RSV");
            assert_eq!(hdr[3], 0x03, "ATYP must be DomainName (0x03)");
            assert_eq!(hdr[4], 17, "domain length");
            assert_eq!(&rest[..17], b"udp.relay.example");
            let port = u16::from_be_bytes([rest[17], rest[18]]);
            assert_ne!(port, 0, "advertised UDP port must be non-zero");
        }

        // Positive 2: IP udpAdvertiseAddress still replies with ATYP=0x01 + IPv4 + bound UDP port.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut client = client_res.unwrap();
            let (server_stream, peer_addr) = accept_res.unwrap();
            let local_addr = server_stream.local_addr().unwrap();
            let inbound_io = InboundClientIo::from_plain(server_stream, local_addr, peer_addr);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();

            let (reply, server_res) = tokio::join!(
                async {
                    let mut reply = [0u8; 10];
                    client.read_exact(&mut reply).await.unwrap();
                    drop(client);
                    reply
                },
                serve_socks_udp_associate_io(
                    inbound_io,
                    pending,
                    ip_plan,
                    SocksNonConnectContext {
                        local_addr,
                        dispatcher: &dispatcher,
                        inbound_tag: Some("socks-ip"),
                        inbound_protocol: Some(InboundProtocol::Socks),
                        authed_username: None,
                        user_policy_name: None,
                        admitted_policy: None,
                        reply: SocksReplyContext {
                            deadline: now + Duration::from_secs(5),
                            admitted_at: now,
                            cancellation: &cancel,
                            observer: &observer,
                        },
                        streams: &streams,
                    },
                    &mut report,
                )
            );
            assert!(server_res.is_ok());
            assert_eq!(&reply[..8], &[0x05, 0x00, 0x00, 0x01, 203, 0, 113, 10]);
            let port = u16::from_be_bytes([reply[8], reply[9]]);
            assert_ne!(port, 0);
        }

        // Negative: invalid domain lengths fail closed (None from wire encoder).
        assert!(weneed_socks_wire::encode_connect_reply_domain(SocksReplyCode::Succeeded, "", 53).is_none());
        let over = "x".repeat(256);
        assert!(weneed_socks_wire::encode_connect_reply_domain(SocksReplyCode::Succeeded, &over, 53).is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::too_many_lines,
        reason = "End-to-end SOCKS5 UDP ASSOCIATE first-packet lock and verified UnixLocal loopback test"
    )]
    async fn locks_client_only_after_valid_datagram_and_supports_verified_unix_local() {
        struct DirectEchoUdpDispatcher;
        impl crate::udp_hooks::UdpDispatcher for DirectEchoUdpDispatcher {
            fn open_destination<'a>(
                &'a self,
                req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
                _cancel: &'a CancellationToken,
            ) -> crate::native_socks_transport::NativeFuture<
                'a,
                Result<crate::udp_hooks::UdpOpen, crate::udp_hooks::UdpDispatchError>,
            > {
                Box::pin(async move {
                    let target = match req.logical.host() {
                        weneed_routing_core::Host::Ip(ip) => SocketAddr::new(ip.to_canonical(), req.logical.port()),
                        weneed_routing_core::Host::Domain(_) => return Err(crate::udp_hooks::UdpDispatchError::Unsupported),
                    };
                    let sock = Arc::new(
                        tokio::net::UdpSocket::bind("127.0.0.1:0")
                            .await
                            .map_err(|e| crate::udp_hooks::UdpDispatchError::Io(e.kind()))?,
                    );
                    sock.connect(target)
                        .await
                        .map_err(|e| crate::udp_hooks::UdpDispatchError::Io(e.kind()))?;
                    let (dn_tx, dn_rx) = tokio::sync::mpsc::channel(16);
                    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
                    let s_rx = Arc::clone(&sock);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while let Ok(n) = s_rx.recv(&mut buf).await {
                            if dn_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    });
                    tokio::spawn(async move {
                        while let Some(pkt) = up_rx.recv().await {
                            if sock.send(&pkt).await.is_err() {
                                break;
                            }
                        }
                    });
                    Ok(crate::udp_hooks::UdpOpen {
                        outbound_index: 0,
                        connection: Some(crate::udp_hooks::UdpConnection::from_channel(
                            dn_rx, up_tx,
                        )),
                        stream: None,
                        udp_timeout_secs_override: None,
                    })
                })
            }
        }

        struct EchoControlDispatcher(Arc<dyn crate::udp_hooks::UdpDispatcher>);
        impl super::super::bind_handshake::DynSocksControlDispatcher for EchoControlDispatcher {
            fn dyn_resolve_bind_domain<'a>(
                &'a self,
                _domain: &'a weneed_routing_core::DomainName,
                _deadline: Instant,
                _cancellation: &'a CancellationToken,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<Vec<IpAddr>, crate::TcpDispatchError>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
            }
            fn dyn_bind_wait_timeout(&self, _: Option<&str>, _: Option<&str>) -> Duration {
                Duration::from_secs(1)
            }
            fn dyn_inbound_handshake_timeout(&self, _: Option<&str>) -> Option<Duration> {
                None
            }
            fn dyn_effective_stream_timeouts(
                &self,
                _: Option<&str>,
                _: Option<&str>,
                _: Option<usize>,
            ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
                None
            }
            fn dyn_live_conn_counters(
                &self,
                _: Option<usize>,
            ) -> Option<crate::stats_hooks::ActiveConnectionCounters> {
                None
            }
            fn dyn_stats_collector(&self) -> Option<crate::stats_hooks::DynStatsCollector> {
                None
            }
            fn dyn_outbound_tag(&self, _: usize) -> Option<&str> {
                Some("direct")
            }
            #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
            fn dyn_udp_dispatcher(&self) -> Option<Arc<dyn crate::udp_hooks::UdpDispatcher>> {
                Some(Arc::clone(&self.0))
            }
            fn dyn_resource_budgets(&self) -> Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>> {
                None
            }
            fn dyn_dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
                None
            }
        }

        let json = r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": true}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let socks_plan = parsed.inbounds()[0].socks().expect("socks plan");

        // Echo UDP upstream server for verifying real relay lock behavior.
        let echo_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let dispatcher = EchoControlDispatcher(Arc::new(DirectEchoUdpDispatcher));
        let streams = StreamBudget::bounded(16);
        let observer = ();

        // 1. Positive + Negative (first-packet lock): bogus/malformed datagram from attacker port on
        //    127.0.0.1 MUST NOT hijack `locked_client`; valid client port locks and receives reply.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut ctrl_client = client_res.unwrap();
            let (server_stream, peer_addr) = accept_res.unwrap();
            let local_addr = server_stream.local_addr().unwrap();
            let inbound_io = InboundClientIo::from_plain(server_stream, local_addr, peer_addr);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();

            let ((), server_res) = tokio::join!(
                async {
                    let mut reply = [0u8; 10];
                    ctrl_client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply[1], 0x00, "UDP ASSOCIATE should succeed");
                    let udp_port = u16::from_be_bytes([reply[8], reply[9]]);
                    let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);

                    let attacker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let legit = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

                    let echo_dest = Destination::new(
                        Network::Udp,
                        Host::Ip(echo_addr.ip()),
                        echo_addr.port(),
                    );
                    // Attacker sends malformed header (non-zero FRAG=0x01) AND empty-payload frame first.
                    attacker.send_to(&[0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53, b'x'], relay_addr).await.unwrap();
                    let mut empty_frame = Vec::new();
                    assert!(encode_socks5_udp_datagram(&echo_dest, b"", &mut empty_frame));
                    attacker.send_to(&empty_frame, relay_addr).await.unwrap();

                    // Legitimate client sends valid non-empty SOCKS5 UDP datagram -> must lock to legit!
                    let mut valid_frame = Vec::new();
                    assert!(encode_socks5_udp_datagram(&echo_dest, b"legit-ping", &mut valid_frame));
                    legit.send_to(&valid_frame, relay_addr).await.unwrap();

                    let mut resp_buf = [0u8; 256];
                    let (rn, _) = tokio::time::timeout(
                        Duration::from_secs(20),
                        legit.recv_from(&mut resp_buf),
                    )
                    .await
                    .expect("legit client must receive echoed UDP reply (not hijacked by attacker)")
                    .unwrap();
                    let (_, rpayload) = decode_socks5_udp_datagram(&resp_buf[..rn]).unwrap();
                    assert_eq!(rpayload, b"legit-ping");

                    legit
                        .send_to(&empty_frame, relay_addr)
                        .await
                        .expect("send empty payload after peer lock");
                    let (rn, peer) = tokio::time::timeout(
                        Duration::from_secs(10),
                        legit.recv_from(&mut resp_buf),
                    )
                    .await
                    .expect("an established association must relay empty UDP data")
                    .expect("receive empty payload reply");
                    assert_eq!(peer, relay_addr);
                    assert_eq!(&resp_buf[..rn], empty_frame.as_slice());

                    // After lock, even a valid frame from attacker must be ignored.
                    let mut attacker_valid = Vec::new();
                    assert!(encode_socks5_udp_datagram(&echo_dest, b"spoof", &mut attacker_valid));
                    attacker.send_to(&attacker_valid, relay_addr).await.expect("unbound source");
                    legit.send_to(&valid_frame, relay_addr).await.expect("locked source");
                    let (rn, _) = tokio::time::timeout(
                        Duration::from_secs(20),
                        legit.recv_from(&mut resp_buf),
                    )
                    .await
                    .expect("established sender retained the association")
                    .expect("receive after rejected sender");
                    assert_eq!(&resp_buf[..rn], valid_frame.as_slice());
                    let error = attacker.try_recv_from(&mut resp_buf)
                        .expect_err("unbound sender received a response");
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    drop(ctrl_client);
                },
                serve_socks_udp_associate_io(
                    inbound_io,
                    pending,
                    socks_plan,
                    SocksNonConnectContext {
                        local_addr,
                        dispatcher: &dispatcher,
                        inbound_tag: Some("socks-in"),
                        inbound_protocol: Some(InboundProtocol::Socks),
                        authed_username: None,
                        user_policy_name: None,
                        admitted_policy: None,
                        reply: SocksReplyContext {
                            deadline: now + Duration::from_secs(5),
                            admitted_at: now,
                            cancellation: &cancel,
                            observer: &observer,
                        },
                        streams: &streams,
                    },
                    &mut report,
                )
            );
            assert!(server_res.is_ok());
        }

        // 2. Positive: Verified filesystem UnixLocal with physical_socket_options binds 127.0.0.1 and succeeds.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut ctrl_client = client_res.unwrap();
            let (server_stream, _) = accept_res.unwrap();
            let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::unix_local(local_addr, true)
                .with_physical_socket_options(weneed_config_adapter::InboundSocketOptions::default());
            let inbound_io = InboundClientIo::from_plain_with_context(server_stream, Vec::new(), endpoint);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();
            let (reply, server_res) = tokio::join!(
                async {
                    let mut reply = [0u8; 10];
                    ctrl_client.read_exact(&mut reply).await.unwrap();
                    drop(ctrl_client);
                    reply
                },
                serve_socks_udp_associate_io(
                    inbound_io,
                    pending,
                    socks_plan,
                    SocksNonConnectContext {
                        local_addr,
                        dispatcher: &dispatcher,
                        inbound_tag: Some("socks-unix"),
                        inbound_protocol: Some(InboundProtocol::Socks),
                        authed_username: None,
                        user_policy_name: None,
                        admitted_policy: None,
                        reply: SocksReplyContext {
                            deadline: now + Duration::from_secs(5),
                            admitted_at: now,
                            cancellation: &cancel,
                            observer: &observer,
                        },
                        streams: &streams,
                    },
                    &mut report,
                )
            );
            assert!(server_res.is_ok());
            assert_eq!(&reply[..8], &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1]);
            assert_ne!(u16::from_be_bytes([reply[8], reply[9]]), 0);
        }

        // 3. Negative: Unverified/abstract UnixLocal (`verified_fs: false`) MUST reject with 0x02.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut ctrl_client = client_res.unwrap();
            let (server_stream, _) = accept_res.unwrap();
            let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::unix_local(local_addr, false)
                .with_physical_socket_options(weneed_config_adapter::InboundSocketOptions::default());
            let inbound_io = InboundClientIo::from_plain_with_context(server_stream, Vec::new(), endpoint);
            let pending = PendingSocksConnect::new_udp_associate(
                crate::SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                0,
                Vec::new(),
            );
            let cancel = CancellationToken::new();
            let mut report = <crate::socks_raw_async_session::AsyncRawSocksSessionReport as crate::native_socks_transport::NativeFrontendReport>::new_report();
            let now = Instant::now();
            let outcome = serve_socks_udp_associate_io(
                inbound_io,
                pending,
                socks_plan,
                SocksNonConnectContext {
                    local_addr,
                    dispatcher: &dispatcher,
                    inbound_tag: Some("socks-unix-abstract"),
                    inbound_protocol: Some(InboundProtocol::Socks),
                    authed_username: None,
                    user_policy_name: None,
                    admitted_policy: None,
                    reply: SocksReplyContext {
                        deadline: now + Duration::from_secs(5),
                        admitted_at: now,
                        cancellation: &cancel,
                        observer: &observer,
                    },
                    streams: &streams,
                },
                &mut report,
            )
            .await
            .unwrap();
            assert!(matches!(outcome, SocksNonConnectOutcome::Blocked));
            let mut reply = [0u8; 10];
            ctrl_client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x02, "unverified/abstract UnixLocal must reject UDP ASSOCIATE with 0x02");
        }

        echo_task.abort();
        assert!(echo_task.await.expect_err("echo cancellation").is_cancelled());
    }
}
