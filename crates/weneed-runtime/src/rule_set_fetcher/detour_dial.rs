// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::digest::{SHA256, digest};
use weneed_config_adapter::{DirectDialSources, NativeRemoteGroupPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, EgressFilter, Host, Network, ResolveQuery};

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::native_socks_transport::NativeFrontendReport as _;
use crate::outbound_mux_pool::NullMuxObserver;
use crate::raw_native::RawNativeEndpoint;
use crate::socks_handshake::SocksReplyVersion;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

use super::{CancelOnDrop, DetourTransportOwners, StartupWsTarget};
use super::{
    ConnectedStream, DetourMeta, DialFailureCause, DialPath, FetchError, ParsedHttpUrl,
    PreparedDetour, TargetHostFamily,
};

pub(super) async fn dial_hop(
    url: &ParsedHttpUrl,
    group: &NativeRemoteGroupPlan,
    detour: Option<&PreparedDetour>,
    dns: Option<&ConfiguredDnsResolver>,
    platform: &PlatformNetwork,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(ConnectedStream, [u8; 32]), FetchError> {
    dial_hop_target(
        url,
        group.domain_resolver,
        detour,
        dns,
        platform,
        deadline,
        cancel,
    )
    .await
}

pub(crate) fn pick_static_group_leaf(
    member_indices: &[usize],
    fallback_index: Option<usize>,
    leaves: &std::collections::BTreeMap<usize, PreparedDetour>,
) -> Option<PreparedDetour> {
    for idx in member_indices.iter().copied().chain(fallback_index) {
        if let Some(leaf) = leaves.get(&idx) {
            return Some(leaf.clone());
        }
    }
    leaves.values().next().cloned()
}

struct DialHostRequest<'a> {
    connect_host: &'a str,
    port: u16,
    canonical_for_digest: &'a str,
    group_domain_resolver: Option<weneed_routing_core::DnsResolverId>,
    dns: Option<&'a ConfiguredDnsResolver>,
    platform: &'a PlatformNetwork,
    deadline: Instant,
    cancel: &'a CancellationToken,
}

enum ResolvedDetour<'a> {
    Borrowed(&'a PreparedDetour),
    Owned(Box<PreparedDetour>),
}

impl ResolvedDetour<'_> {
    fn as_ref(&self) -> &PreparedDetour {
        match self {
            Self::Borrowed(d) => d,
            Self::Owned(d) => d,
        }
    }
}

struct DirectDetourParams<'a> {
    platform: &'a PlatformNetwork,
    sources: &'a DirectDialSources,
    send_through: Option<IpAddr>,
    egress_filter: Option<&'a Arc<EgressFilter>>,
    domain_resolver: Option<weneed_routing_core::DnsResolverId>,
    identity_digest: &'a [u8; 32],
}

fn host_text_family(host: &str) -> TargetHostFamily {
    match host.parse::<IpAddr>() {
        Ok(ip) => match ip.to_canonical() {
            IpAddr::V4(_) => TargetHostFamily::Ipv4,
            IpAddr::V6(_) => TargetHostFamily::Ipv6,
        },
        Err(_) if !host.is_empty() => TargetHostFamily::Domain,
        Err(_) => TargetHostFamily::Unknown,
    }
}

fn resolve_detour_leaf<'a>(
    effective_detour: &'a PreparedDetour,
    connect_host: &str,
    port: u16,
) -> Result<(ResolvedDetour<'a>, Option<Box<str>>), FetchError> {
    match effective_detour {
        PreparedDetour::Group {
            meta,
            registry,
            fallback,
            group_index,
            leaves,
        } => {
            let group_path = DialPath::from_meta(meta, None);
            let reg = registry.get().map_or(fallback.as_ref(), Arc::as_ref);
            let host = connect_host
                .parse::<IpAddr>()
                .map(|ip| Host::Ip(ip.to_canonical()))
                .or_else(|_| DomainName::from_hostname(connect_host).map(Host::Domain))
                .map_err(|_| FetchError::InvalidUrl("invalid detour hostname"))?;
            let dest = Destination::new(Network::Tcp, host, port);
            let (leaf_idx, _) = reg
                .resolve_outbound(
                    *group_index,
                    &dest,
                    &weneed_routing_core::IngressContext::default(),
                )
                .map_err(|_| {
                    FetchError::dial_with_path(
                        group_path.clone(),
                        DialFailureCause::Message(
                            "group detour resolved no available outbound".to_owned(),
                        ),
                    )
                })?;
            let leaf = leaves.get(&leaf_idx).cloned().ok_or_else(|| {
                FetchError::dial_with_path(
                    group_path,
                    DialFailureCause::Message(
                        "group detour member unsupported for remote ruleSet".to_owned(),
                    ),
                )
            })?;
            Ok((ResolvedDetour::Owned(Box::new(leaf)), Some(meta.tag.clone())))
        }
        PreparedDetour::StaticGroup {
            meta,
            member_indices,
            fallback_index,
            leaves,
        } => {
            let leaf = pick_static_group_leaf(member_indices, *fallback_index, leaves).ok_or_else(
                || {
                    FetchError::dial_with_path(
                        DialPath::from_meta(meta, None),
                        DialFailureCause::Message(
                            "static group detour has no supported member".to_owned(),
                        ),
                    )
                },
            )?;
            Ok((ResolvedDetour::Owned(Box::new(leaf)), Some(meta.tag.clone())))
        }
        other @ (PreparedDetour::Direct { .. } | PreparedDetour::Vless { .. }) =>
            Ok((ResolvedDetour::Borrowed(other), None)),
    }
}

async fn dial_direct_detour(
    req: &DialHostRequest<'_>,
    direct: DirectDetourParams<'_>,
    path: DialPath,
) -> Result<(ConnectedStream, [u8; 32]), FetchError> {
    let resolver_id = req.group_domain_resolver.or(direct.domain_resolver);
    let mut ips = resolve_target_ips(
        req.connect_host,
        req.port,
        resolver_id,
        req.dns,
        req.deadline,
        req.cancel,
    )
    .await?;
    if let Some(filter) = direct.egress_filter {
        ips.retain(|ip| filter.allows(Network::Tcp, SocketAddr::new(*ip, req.port)));
    }
    if ips.is_empty() {
        return Err(FetchError::EgressDenied);
    }
    let path_dns_digest =
        compute_path_dns_digest(direct.identity_digest, req.canonical_for_digest, &ips);
    let mut last_err = None;
    let count = ips.len();
    for (idx, ip) in ips.into_iter().enumerate() {
        if req.cancel.is_cancelled() {
            return Err(FetchError::Cancelled);
        }
        let rem = req.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(FetchError::TimedOut);
        }
        let remaining_attempts = u32::try_from(count.saturating_sub(idx))
            .unwrap_or(u32::MAX)
            .max(1);
        let attempt_deadline = Instant::now() + rem / remaining_attempts;
        let addr = SocketAddr::new(ip, req.port);
        let bind = direct.sources.for_address(ip).or(direct.send_through);
        let permit = direct
            .platform
            .reserve_outbound_socket()
            .map_err(|e| FetchError::dial_with_path(path.clone(), DialFailureCause::Platform(e)))?;
        let check = || {
            if req.cancel.is_cancelled() {
                Err(PlatformNetworkError::Cancelled)
            } else if Instant::now() >= attempt_deadline {
                Err(PlatformNetworkError::DeadlineExceeded)
            } else {
                Ok(())
            }
        };
        match direct
            .platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                addr,
                bind,
                attempt_deadline,
                check,
                req.cancel.cancelled(),
                None,
            )
            .await
        {
            Ok((stream, lease)) => {
                return Ok((
                    ConnectedStream::Direct {
                        stream,
                        _lease: lease,
                        _permit: permit,
                    },
                    path_dns_digest,
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }
    let cause = last_err.map_or_else(
        || DialFailureCause::Message("no dialable addresses".to_owned()),
        DialFailureCause::Platform,
    );
    Err(FetchError::dial_with_path(path, cause))
}

async fn dial_vless_detour(
    req: &DialHostRequest<'_>,
    endpoint: &Arc<RawNativeEndpoint>,
    counters: &Arc<RawCounters>,
    startup_ws_target: Option<&StartupWsTarget>,
    owners: &Arc<DetourTransportOwners>,
    identity_digest: &[u8; 32],
    path: DialPath,
) -> Result<(ConnectedStream, [u8; 32]), FetchError> {
    ensure_startup_ws_resolved(
        startup_ws_target,
        req.group_domain_resolver,
        req.dns,
        req.deadline,
        req.cancel,
    )
    .await?;
    let (destinations, ips_for_digest) = if let Ok(ip) = req.connect_host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        (
            vec![Destination::new(Network::Tcp, Host::Ip(ip), req.port)],
            vec![ip],
        )
    } else if let Some(resolver_id) = req.group_domain_resolver {
        let resolved_ips = resolve_target_ips(
            req.connect_host,
            req.port,
            Some(resolver_id),
            req.dns,
            req.deadline,
            req.cancel,
        )
        .await?;
        let ordered = weneed_protocols::plain_tcp::interleave_ip_families(&resolved_ips);
        if ordered.is_empty() {
            return Err(FetchError::Dns("empty resolution".to_owned()));
        }
        let dests = ordered
            .iter()
            .map(|&ip| Destination::new(Network::Tcp, Host::Ip(ip), req.port))
            .collect();
        (dests, resolved_ips)
    } else {
        let domain = DomainName::from_hostname(req.connect_host)
            .map_err(|_| FetchError::InvalidUrl("invalid detour hostname"))?;
        (
            vec![Destination::new(
                Network::Tcp,
                Host::Domain(domain),
                req.port,
            )],
            Vec::new(),
        )
    };
    let path_dns_digest =
        compute_path_dns_digest(identity_digest, req.canonical_for_digest, &ips_for_digest);
    let total = destinations.len();
    let mut last_cause: Option<DialFailureCause> = None;
    for (idx, dest) in destinations.into_iter().enumerate() {
        if req.cancel.is_cancelled() {
            return Err(FetchError::Cancelled);
        }
        let now = Instant::now();
        let rem = req.deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(FetchError::TimedOut);
        }
        let remaining_attempts = total.saturating_sub(idx).max(1);
        let attempt_deadline = if remaining_attempts <= 1 {
            req.deadline
        } else {
            let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX).max(1);
            let slice = (rem / divisor).max(std::time::Duration::from_millis(1));
            now.checked_add(slice)
                .map_or(req.deadline, |t| t.min(req.deadline))
        };
        match open_detour_upload_ready(
            endpoint.as_ref(),
            counters,
            &dest,
            attempt_deadline,
            req.cancel,
        )
        .await
        {
            Ok(ready) => {
                let stream =
                    wrap_vless_upload_ready(ready, req.deadline, Arc::clone(owners), req.cancel);
                return Ok((stream, path_dns_digest));
            }
            Err(cause) => {
                if req.cancel.is_cancelled() {
                    return Err(FetchError::Cancelled);
                }
                last_cause = Some(cause);
            }
        }
    }
    let cause = last_cause
        .unwrap_or_else(|| DialFailureCause::Message("no dialable addresses".to_owned()));
    Err(FetchError::dial_with_path(path, cause))
}

pub(crate) fn dial_detour_host_tcp<'a>(
    host_text: &'a str,
    port: u16,
    detour: &'a PreparedDetour,
    dns: Option<&'a ConfiguredDnsResolver>,
    platform: &'a PlatformNetwork,
    deadline: Instant,
    cancel: &'a CancellationToken,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<ConnectedStream, FetchError>> + Send + 'a>,
> {
    Box::pin(async move {
        let req = DialHostRequest {
            connect_host: host_text,
            port,
            canonical_for_digest: host_text,
            group_domain_resolver: None,
            dns,
            platform,
            deadline,
            cancel,
        };
        let (stream, _) = dial_host_target(&req, Some(detour)).await?;
        Ok(stream)
    })
}

pub(super) async fn dial_hop_target(
    url: &ParsedHttpUrl,
    group_domain_resolver: Option<weneed_routing_core::DnsResolverId>,
    detour: Option<&PreparedDetour>,
    dns: Option<&ConfiguredDnsResolver>,
    platform: &PlatformNetwork,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(ConnectedStream, [u8; 32]), FetchError> {
    let req = DialHostRequest {
        connect_host: &url.connect_host,
        port: url.port,
        canonical_for_digest: &url.canonical,
        group_domain_resolver,
        dns,
        platform,
        deadline,
        cancel,
    };
    dial_host_target(&req, detour).await
}

async fn dial_host_target(
    req: &DialHostRequest<'_>,
    detour: Option<&PreparedDetour>,
) -> Result<(ConnectedStream, [u8; 32]), FetchError> {
    let target_family = host_text_family(req.connect_host);
    let is_explicit_detour = detour.is_some();
    let default_detour = PreparedDetour::Direct {
        meta: DetourMeta::new("direct", "direct", target_family),
        platform: Box::new(req.platform.clone()),
        sources: DirectDialSources::default(),
        send_through: None,
        egress_filter: None,
        domain_resolver: None,
        identity_digest: [0u8; 32],
    };
    let (resolved, group_tag) = resolve_detour_leaf(
        detour.unwrap_or(&default_detour),
        req.connect_host,
        req.port,
    )?;

    match resolved.as_ref() {
        PreparedDetour::Direct {
            meta,
            platform: direct_platform,
            sources,
            send_through,
            egress_filter,
            domain_resolver,
            identity_digest,
        } => {
            let path = if is_explicit_detour {
                DialPath::Detour {
                    tag: meta.tag.clone(),
                    group_tag,
                    protocol: meta.protocol,
                    server_host_family: target_family,
                }
            } else {
                DialPath::Direct {
                    target_host_family: target_family,
                }
            };
            dial_direct_detour(
                req,
                DirectDetourParams {
                    platform: direct_platform,
                    sources,
                    send_through: *send_through,
                    egress_filter: egress_filter.as_ref(),
                    domain_resolver: *domain_resolver,
                    identity_digest,
                },
                path,
            )
            .await
        }
        PreparedDetour::Vless {
            meta,
            endpoint,
            counters,
            startup_ws_target,
            _owners: owners,
            identity_digest,
        } => {
            let path = DialPath::from_meta(meta, group_tag);
            dial_vless_detour(
                req,
                endpoint,
                counters,
                startup_ws_target.as_ref(),
                owners,
                identity_digest,
                path,
            )
            .await
        }
        PreparedDetour::Group { meta, .. } | PreparedDetour::StaticGroup { meta, .. } => Err(
            FetchError::dial_with_path(
                DialPath::from_meta(meta, group_tag),
                DialFailureCause::Message("group detour resolved to nested group".to_owned()),
            ),
        ),
    }
}

pub(crate) async fn ensure_startup_ws_resolved(
    ws: Option<&StartupWsTarget>,
    fallback_resolver: Option<weneed_routing_core::DnsResolverId>,
    dns: Option<&ConfiguredDnsResolver>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), FetchError> {
    let Some(ws) = ws else {
        return Ok(());
    };
    if ws.slot.get().is_some() {
        return Ok(());
    }
    let ips = resolve_target_ips(
        &ws.domain,
        ws.port,
        ws.resolver.or(fallback_resolver),
        dns,
        deadline,
        cancel,
    )
    .await?;
    let ipv4 = ips.into_iter().find(IpAddr::is_ipv4).ok_or_else(|| {
        FetchError::Dns("startup WebSocket physical domain requires an IPv4 address".to_owned())
    })?;
    let _ = ws.slot.set(SocketAddr::new(ipv4, ws.port));
    Ok(())
}

pub(crate) async fn open_detour_upload_ready(
    endpoint: &RawNativeEndpoint,
    counters: &Arc<RawCounters>,
    dest: &Destination,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<RawUploadReady, DialFailureCause> {
    let facts = Arc::new(RawSessionFacts::new());
    match endpoint {
        RawNativeEndpoint::Vless(ep) => {
            let protocol = ep.protocol_label();
            ep.begin_scoped(dest, deadline, cancel, facts, None)
                .await
                .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset(protocol)))
        }
        RawNativeEndpoint::Vmess(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("vmess"))),
        RawNativeEndpoint::Trojan(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("trojan"))),
        #[cfg(feature = "transport-anytls")]
        RawNativeEndpoint::AnyTls(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map(RawUploadReady::AnyTls)
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("anytls"))),
        #[cfg(feature = "transport-hysteria2")]
        RawNativeEndpoint::Hysteria2(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map(RawUploadReady::Hysteria2)
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("hysteria2"))),
        #[cfg(feature = "transport-tuic")]
        RawNativeEndpoint::Tuic(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map(RawUploadReady::Tuic)
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("tuic"))),
        RawNativeEndpoint::Http(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("http"))),
        RawNativeEndpoint::Socks(ep) => ep
            .begin_scoped(dest, deadline, cancel, facts, None)
            .await
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("socks"))),
        RawNativeEndpoint::Wireguard(ep) => ep
            .connect_raw_tcp(dest, deadline, cancel, facts, counters)
            .await
            .map_err(|e| DialFailureCause::Outbound(e.with_protocol_if_unset("wireguard"))),
        _ => Err(DialFailureCause::Message(
            "remote rule-set detour does not support this outbound protocol".to_owned(),
        )),
    }
}

pub(crate) fn wrap_vless_upload_ready(
    ready: RawUploadReady,
    deadline: Instant,
    owners: Arc<DetourTransportOwners>,
    parent_cancel: &CancellationToken,
) -> ConnectedStream {
    let (client_end, bridge_end) = tokio::io::duplex(64 * 1024);
    let drop_cancel = CancellationToken::new();
    let p_cancel = parent_cancel.clone();
    let d_cancel = drop_cancel.clone();
    tokio::spawn(async move {
        let _keep_owners = owners;
        let task_cancel = CancellationToken::new();
        let (mut rd, mut wr) = tokio::io::split(bridge_end);
        let mut report = AsyncRawSocksSessionReport::new_report();
        let observer = NullMuxObserver;
        let serve = ready.serve_ready_split_io(
            &mut rd,
            &mut wr,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Vec::new(),
            SocksReplyVersion::V5,
            true,
            deadline,
            Instant::now(),
            &task_cancel,
            &observer,
            &mut report,
        );
        tokio::pin!(serve);
        let interrupted = tokio::select! {
            biased;
            _ = &mut serve => false,
            () = p_cancel.cancelled() => true,
            () = d_cancel.cancelled() => true,
        };
        if interrupted {
            task_cancel.cancel();
            let _ = serve.await;
        }
    });
    ConnectedStream::DetourDuplex {
        stream: client_end,
        _bridge_cancel: CancelOnDrop(drop_cancel),
    }
}

async fn resolve_target_ips(
    host: &str,
    port: u16,
    resolver_id: Option<weneed_routing_core::DnsResolverId>,
    dns: Option<&ConfiguredDnsResolver>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<IpAddr>, FetchError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip.to_canonical()]);
    }
    if let Some(dns) = dns {
        let domain = DomainName::from_hostname(host)
            .map_err(|_| FetchError::InvalidUrl("invalid hostname for DNS lookup"))?;
        let dns_owned = dns.clone();
        let cancel_owned = cancel.clone();
        let ips = tokio::task::spawn_blocking(move || {
            dns_owned.lookup_bootstrap(&domain, ResolveQuery::BOTH, resolver_id, deadline, &cancel_owned)
        })
        .await
        .map_err(|e| FetchError::Dns(format!("blocking join failed: {e}")))?
        .map_err(|e| FetchError::Dns(format!("{e:?}")))?;
        let canonical = ips.into_iter().map(|ip| ip.to_canonical()).collect::<Vec<_>>();
        if canonical.is_empty() {
            return Err(FetchError::Dns("no usable IP addresses".to_owned()));
        }
        return Ok(canonical);
    }
    if resolver_id.is_some() {
        return Err(FetchError::Dns(
            "named domainResolver configured but no configured DNS engine active".to_owned(),
        ));
    }
    let addrs = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => return Err(FetchError::TimedOut),
        res = tokio::net::lookup_host((host, port)) => {
            res.map_err(|e| FetchError::Dns(e.to_string()))?
        }
    };
    let ips = addrs.map(|a| a.ip().to_canonical()).collect::<Vec<_>>();
    if ips.is_empty() {
        return Err(FetchError::Dns("system DNS returned empty addresses".to_owned()));
    }
    Ok(ips)
}

fn compute_path_dns_digest(detour_id: &[u8; 32], uri: &str, ips: &[IpAddr]) -> [u8; 32] {
    let mut sorted = ips.iter().copied().collect::<BTreeSet<_>>();
    let mut buf = Vec::with_capacity(64 + uri.len() + sorted.len() * 17);
    buf.extend_from_slice(b"WNRS-PATH-V1\0");
    buf.extend_from_slice(detour_id);
    buf.extend_from_slice(&(uri.len() as u64).to_be_bytes());
    buf.extend_from_slice(uri.as_bytes());
    buf.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for ip in std::mem::take(&mut sorted) {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(4);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(6);
                buf.extend_from_slice(&v6.octets());
            }
        }
    }
    let digest_val = digest(&SHA256, &buf);
    let mut out = [0u8; 32];
    let bytes = digest_val.as_ref();
    let copy_len = out.len().min(bytes.len());
    if let (Some(dst), Some(src)) = (out.get_mut(..copy_len), bytes.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
    out
}
