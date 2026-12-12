// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::{
    InboundHandlerPlan, InboundProtocolPlan, ProxyProtocolKind, StreamNetwork,
};

#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;
use crate::tcp_outbound::raw::CoreNativeRawSocksPrepareError;

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
use super::listeners::collect_quic_udp_sockets;
use super::listeners::{
    TcpPushOpts, UdpPushOpts, prepare_inbound_security, primary_listen_addrs, push_unique_tcp,
    push_unique_trojan_udp, push_unique_udp, queue_host_selections,
};
#[cfg(feature = "transport-hysteria2")]
use super::prepared::RawHy2Target;
#[cfg(feature = "transport-tuic")]
use super::prepared::RawTuicTarget;
use super::prepared::{
    HostSelectionTargetKind, Hy2TargetsVec, PendingHostSelectionGroup, PreSlot, RawInboundTarget,
    TrojanUdpTarget, TuicTargetsVec, UdpTargetsVec,
};

pub(super) struct NativeInboundCollect<'a> {
    pub(super) tcp_targets: &'a mut Vec<RawInboundTarget>,
    pub(super) udp_targets: &'a mut UdpTargetsVec,
    pub(super) hy2_targets: &'a mut Hy2TargetsVec,
    pub(super) tuic_targets: &'a mut TuicTargetsVec,
    pub(super) trojan_udp_targets: &'a mut Vec<TrojanUdpTarget>,
    pub(super) shadowsocks_udp_targets: &'a mut Vec<TrojanUdpTarget>,
    pub(super) host_selection_groups: &'a mut Vec<PendingHostSelectionGroup>,
    #[cfg(target_os = "linux")]
    pub(super) netns_map: &'a mut raw_outbound::LinuxNetnsMap,
}

#[derive(Clone, Copy)]
enum StreamTransportProto {
    Vless,
    Trojan,
    Shadowsocks,
}

#[derive(Clone, Copy)]
enum TrojanOrSsKind {
    Trojan,
    Shadowsocks,
}

fn validate_stream_transport_feature(
    proto: StreamTransportProto,
    network: StreamNetwork,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let messages = match network {
        StreamNetwork::Ws if !cfg!(feature = "transport-ws") => Some((
            "VLESS WebSocket inbound requires transport-ws",
            "Trojan WebSocket inbound requires transport-ws",
            "Shadowsocks WebSocket inbound requires transport-ws",
        )),
        StreamNetwork::HttpUpgrade if !cfg!(feature = "transport-httpupgrade") => Some((
            "VLESS HTTPUpgrade inbound requires transport-httpupgrade",
            "Trojan HTTPUpgrade inbound requires transport-httpupgrade",
            "Shadowsocks HTTPUpgrade inbound requires transport-httpupgrade",
        )),
        StreamNetwork::Http1 | StreamNetwork::H2 if !cfg!(feature = "transport-legacy-http") => {
            Some((
                "VLESS HTTP inbound requires transport-legacy-http",
                "Trojan HTTP inbound requires transport-legacy-http",
                "Shadowsocks HTTP inbound requires transport-legacy-http",
            ))
        }
        StreamNetwork::Grpc if !cfg!(feature = "transport-grpc") => Some((
            "VLESS gRPC inbound requires transport-grpc",
            "Trojan gRPC inbound requires transport-grpc",
            "Shadowsocks gRPC inbound requires transport-grpc",
        )),
        StreamNetwork::Xhttp if !cfg!(feature = "transport-xhttp") => Some((
            "VLESS XHTTP inbound requires transport-xhttp",
            "Trojan XHTTP inbound requires transport-xhttp",
            "Shadowsocks XHTTP inbound requires transport-xhttp",
        )),
        StreamNetwork::Quic if !cfg!(feature = "transport-quic") => Some((
            "VLESS QUIC inbound requires transport-quic",
            "Trojan QUIC inbound requires transport-quic",
            "Shadowsocks QUIC inbound requires transport-quic",
        )),
        StreamNetwork::Mkcp if !cfg!(feature = "transport-mkcp") => Some((
            "VLESS mKCP inbound requires transport-mkcp",
            "Trojan mKCP inbound requires transport-mkcp",
            "Shadowsocks mKCP inbound requires transport-mkcp",
        )),
        _ => None,
    };
    if let Some((vless, trojan, ss)) = messages {
        let reason = match proto {
            StreamTransportProto::Vless => vless,
            StreamTransportProto::Trojan => trojan,
            StreamTransportProto::Shadowsocks => ss,
        };
        return Err(CoreNativeRawSocksPrepareError::Unsupported(reason));
    }
    Ok(())
}

fn host_selection_target_kind(inbound: &InboundHandlerPlan) -> HostSelectionTargetKind {
    match inbound.protocol() {
        InboundProtocolPlan::Redirect(_) => HostSelectionTargetKind::Standard {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            is_transparent: true,
            #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun-tcp"))]
            is_tproxy: false,
        },
        InboundProtocolPlan::Tproxy(_) => HostSelectionTargetKind::Standard {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            is_transparent: true,
            #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun-tcp"))]
            is_tproxy: true,
        },
        #[cfg(feature = "transport-hysteria2")]
        InboundProtocolPlan::Hysteria2(_) => HostSelectionTargetKind::Hy2,
        #[cfg(feature = "transport-tuic")]
        InboundProtocolPlan::Tuic(_) => HostSelectionTargetKind::Tuic,
        InboundProtocolPlan::Trojan(_) => HostSelectionTargetKind::Trojan,
        InboundProtocolPlan::Shadowsocks(_) => HostSelectionTargetKind::Shadowsocks,
        _ => HostSelectionTargetKind::Standard {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            is_transparent: false,
            #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun-tcp"))]
            is_tproxy: false,
        },
    }
}

fn prepare_direct_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    direct: &weneed_config_adapter::DirectInboundPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let primary_opts = inbound.socket_options();
    if inbound.has_listener() {
        let primary_is_udp_only = inbound.primary_is_udp_only();
        if direct.owns_tcp() && !primary_is_udp_only {
            push_inbound_tcp_listeners(
                index,
                inbound,
                primary_opts,
                #[cfg(target_os = "linux")]
                targets.netns_map,
                targets.tcp_targets,
            )?;
            if direct.owns_udp() {
                push_inbound_udp_listeners(
                    index,
                    inbound,
                    primary_opts,
                    #[cfg(target_os = "linux")]
                    targets.netns_map,
                    targets.udp_targets,
                    false,
                )?;
            }
        } else if direct.owns_udp() {
            push_inbound_udp_listeners(
                index,
                inbound,
                primary_opts,
                #[cfg(target_os = "linux")]
                targets.netns_map,
                targets.udp_targets,
                true,
            )?;
        }
    }
    Ok(PreSlot::Direct)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn push_tproxy_udp_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    primary: &[(
        std::net::SocketAddr,
        Option<std::sync::Arc<weneed_config_adapter::InboundAccessControl>>,
    )],
    include_primary: bool,
    listener_addrs: &mut Vec<std::net::SocketAddr>,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    if include_primary {
        let mut opts = UdpPushOpts {
            options: inbound.socket_options(),
            #[cfg(target_os = "linux")]
            netns_map: targets.netns_map,
            is_tproxy: true,
        };
        for (addr, acl) in primary {
            if !listener_addrs.contains(addr) {
                listener_addrs.push(*addr);
            }
            push_unique_udp(index, *addr, acl.clone(), targets.udp_targets, &mut opts)?;
        }
    }
    for extra in inbound.additional_udp_listeners() {
        if !listener_addrs.contains(&extra.address) {
            listener_addrs.push(extra.address);
        }
        let mut extra_opts = UdpPushOpts {
            options: &extra.options,
            #[cfg(target_os = "linux")]
            netns_map: targets.netns_map,
            is_tproxy: true,
        };
        push_unique_udp(
            index,
            extra.address,
            extra.access_control.clone(),
            targets.udp_targets,
            &mut extra_opts,
        )?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn prepare_tproxy_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    tproxy: &weneed_config_adapter::TproxyInboundPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let primary_opts = inbound.socket_options();
    #[cfg(target_os = "linux")]
    let netns = match primary_opts.netns.as_deref() {
        Some(spec) => Some(targets.netns_map.resolve(spec)?),
        None => None,
    };
    let mut listener_addrs = Vec::new();
    if inbound.has_listener() {
        let primary = primary_listen_addrs(inbound)?;
        let primary_is_udp_only = inbound.primary_is_udp_only();
        if tproxy.owns_tcp() {
            if !primary_is_udp_only {
                let mut opts = TcpPushOpts {
                    options: primary_opts,
                    #[cfg(target_os = "linux")]
                    netns_map: targets.netns_map,
                    is_transparent: true,
                };
                for (addr, acl) in &primary {
                    listener_addrs.push(*addr);
                    push_unique_tcp(index, *addr, acl.clone(), targets.tcp_targets, &mut opts)?;
                }
            }
            for extra in inbound.additional_tcp_listeners() {
                listener_addrs.push(extra.address);
                let mut extra_opts = TcpPushOpts {
                    options: &extra.options,
                    #[cfg(target_os = "linux")]
                    netns_map: targets.netns_map,
                    is_transparent: true,
                };
                push_unique_tcp(
                    index,
                    extra.address,
                    extra.access_control.clone(),
                    targets.tcp_targets,
                    &mut extra_opts,
                )?;
            }
            if tproxy.owns_udp() {
                push_tproxy_udp_listeners(
                    index,
                    inbound,
                    &primary,
                    primary_is_udp_only,
                    &mut listener_addrs,
                    targets,
                )?;
            }
        } else if tproxy.owns_udp() {
            push_tproxy_udp_listeners(
                index,
                inbound,
                &primary,
                true,
                &mut listener_addrs,
                targets,
            )?;
        }
    }
    Ok(PreSlot::Tproxy {
        #[cfg(target_os = "linux")]
        netns,
        listener_addrs: listener_addrs.into(),
    })
}

fn prepare_trojan_or_ss_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    network: StreamNetwork,
    primary_is_udp: bool,
    kind: TrojanOrSsKind,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    if !inbound.has_listener() {
        return Ok(());
    }
    let (h3_err, udp_targets) = match kind {
        TrojanOrSsKind::Trojan => (
            "Trojan XHTTP H3 inbound requires transport-xhttp-h3",
            &mut *targets.trojan_udp_targets,
        ),
        TrojanOrSsKind::Shadowsocks => (
            "Shadowsocks XHTTP H3 inbound requires transport-xhttp-h3",
            &mut *targets.shadowsocks_udp_targets,
        ),
    };
    let primary_is_udp = primary_is_udp || inbound.primary_is_udp_only();
    let primary_opts = inbound.socket_options();
    let mut opts = TcpPushOpts {
        options: primary_opts,
        #[cfg(target_os = "linux")]
        netns_map: targets.netns_map,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        is_transparent: false,
    };
    if primary_is_udp {
        if network == StreamNetwork::Xhttp && !cfg!(feature = "transport-xhttp-h3") {
            return Err(CoreNativeRawSocksPrepareError::Unsupported(h3_err));
        }
        for (addr, acl) in primary_listen_addrs(inbound)? {
            push_unique_trojan_udp(index, addr, acl, udp_targets, &mut opts)?;
        }
    } else {
        for (addr, acl) in primary_listen_addrs(inbound)? {
            push_unique_tcp(index, addr, acl, targets.tcp_targets, &mut opts)?;
        }
        for extra in inbound.additional_tcp_listeners() {
            let mut extra_opts = TcpPushOpts {
                options: &extra.options,
                #[cfg(target_os = "linux")]
                netns_map: opts.netns_map,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                is_transparent: false,
            };
            push_unique_tcp(
                index,
                extra.address,
                extra.access_control.clone(),
                targets.tcp_targets,
                &mut extra_opts,
            )?;
        }
    }
    if !inbound.additional_udp_listeners().is_empty() {
        if network == StreamNetwork::Xhttp && !cfg!(feature = "transport-xhttp-h3") {
            return Err(CoreNativeRawSocksPrepareError::Unsupported(h3_err));
        }
        for extra in inbound.additional_udp_listeners() {
            let mut extra_opts = TcpPushOpts {
                options: &extra.options,
                #[cfg(target_os = "linux")]
                netns_map: opts.netns_map,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                is_transparent: false,
            };
            push_unique_trojan_udp(
                index,
                extra.address,
                extra.access_control.clone(),
                udp_targets,
                &mut extra_opts,
            )?;
        }
    }
    Ok(())
}

fn stream_is_udp_only_xhttp(inbound: &InboundHandlerPlan) -> bool {
    matches!(
        inbound
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::xhttp)
            .and_then(weneed_config_adapter::XhttpPlan::native),
        Some(weneed_config_adapter::NativeXhttpPlan::Inbound { versions, .. })
            if versions.tcp_versions().is_none()
    )
}

fn prepare_vless_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let network = inbound
        .stream()
        .map_or(StreamNetwork::Tcp, weneed_config_adapter::StreamPlan::network);
    validate_stream_transport_feature(StreamTransportProto::Vless, network)?;
    if inbound.has_listener() {
        let (owns_tcp, owns_udp) = vmess_listener_ownership(inbound.stream());
        if owns_udp && network == StreamNetwork::Xhttp && !cfg!(feature = "transport-xhttp-h3") {
            return Err(CoreNativeRawSocksPrepareError::Unsupported(
                "VLESS XHTTP H3 inbound requires transport-xhttp-h3",
            ));
        }
        push_inbound_tcp_udp_listeners(index, inbound, targets, owns_tcp, owns_udp)?;
    }
    Ok(PreSlot::Vless)
}

fn prepare_trojan_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let network = inbound
        .stream()
        .map_or(StreamNetwork::Tcp, weneed_config_adapter::StreamPlan::network);
    validate_stream_transport_feature(StreamTransportProto::Trojan, network)?;
    let primary_is_udp =
        matches!(network, StreamNetwork::Quic | StreamNetwork::Mkcp) || stream_is_udp_only_xhttp(inbound);
    prepare_trojan_or_ss_listeners(
        index,
        inbound,
        network,
        primary_is_udp,
        TrojanOrSsKind::Trojan,
        targets,
    )?;
    Ok(PreSlot::Trojan)
}

fn prepare_shadowsocks_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    ss_plan: &weneed_config_adapter::NativeShadowsocksInboundPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let network = inbound
        .stream()
        .map_or(StreamNetwork::Tcp, weneed_config_adapter::StreamPlan::network);
    validate_stream_transport_feature(StreamTransportProto::Shadowsocks, network)?;
    let is_bare = inbound
        .stream()
        .is_some_and(|stream| ss_plan.is_bare_network_carrier(stream));
    let primary_is_udp = (is_bare && !ss_plan.owns_tcp())
        || matches!(network, StreamNetwork::Quic | StreamNetwork::Mkcp)
        || stream_is_udp_only_xhttp(inbound);
    prepare_trojan_or_ss_listeners(
        index,
        inbound,
        network,
        primary_is_udp,
        TrojanOrSsKind::Shadowsocks,
        targets,
    )?;
    Ok(PreSlot::Shadowsocks)
}

fn prepare_proxy_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let protocol = if inbound.socks().is_some() {
        ProxyProtocolKind::Socks
    } else if inbound.http().is_some() {
        ProxyProtocolKind::Http
    } else {
        ProxyProtocolKind::Mixed
    };
    let security = prepare_inbound_security(inbound, false)?;
    if inbound.has_listener() {
        push_inbound_tcp_listeners(
            index,
            inbound,
            inbound.socket_options(),
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.tcp_targets,
        )?;
    }
    Ok(PreSlot::Proxy { protocol, security })
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "macos"
))]
fn prepare_redirect_inbound(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let primary_opts = inbound.socket_options();
    #[cfg(target_os = "linux")]
    let netns = match primary_opts.netns.as_deref() {
        Some(spec) => Some(targets.netns_map.resolve(spec)?),
        None => None,
    };
    if inbound.has_listener() {
        push_inbound_tcp_listeners(
            index,
            inbound,
            primary_opts,
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.tcp_targets,
        )?;
    }
    Ok(PreSlot::Redirect {
        #[cfg(target_os = "linux")]
        netns,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "exhaustive inbound protocol dispatch across OS and feature cfg matrices"
)]
pub(super) fn prepare_native_inbound_entry(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let primary_opts = inbound.socket_options();
    if !inbound.host_selections().is_empty() {
        queue_host_selections(
            index,
            host_selection_target_kind(inbound),
            inbound,
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.host_selection_groups,
        )?;
    }
    match inbound.protocol() {
        InboundProtocolPlan::Socks(_)
        | InboundProtocolPlan::Http(_)
        | InboundProtocolPlan::Mixed(_) => prepare_proxy_inbound(index, inbound, targets),
        InboundProtocolPlan::Direct(direct) => prepare_direct_inbound(index, inbound, direct, targets),
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos"
        )))]
        InboundProtocolPlan::Redirect(_) => Err(CoreNativeRawSocksPrepareError::Unsupported(
            "redirect requires Linux, Android, FreeBSD, or macOS",
        )),
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        InboundProtocolPlan::Tproxy(_) => Err(CoreNativeRawSocksPrepareError::Unsupported(
            "tproxy requires Linux or Android",
        )),
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos"
        ))]
        InboundProtocolPlan::Redirect(_) => prepare_redirect_inbound(index, inbound, targets),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        InboundProtocolPlan::Tproxy(tproxy) => prepare_tproxy_inbound(index, inbound, tproxy, targets),
        InboundProtocolPlan::SniRouter(_) => {
            if !inbound.has_listener() || inbound.stream().is_some() {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "sniRouter inbound requires plain TCP listener",
                ));
            }
            push_inbound_tcp_listeners(
                index,
                inbound,
                primary_opts,
                #[cfg(target_os = "linux")]
                targets.netns_map,
                targets.tcp_targets,
            )?;
            Ok(PreSlot::SniRouter)
        }
        InboundProtocolPlan::Vless(_) => prepare_vless_inbound(index, inbound, targets),
        InboundProtocolPlan::AnyTls(_) => {
            #[cfg(not(feature = "transport-anytls"))]
            {
                Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "AnyTLS inbound requires transport-anytls",
                ))
            }
            #[cfg(feature = "transport-anytls")]
            {
                if inbound.has_listener() {
                    push_inbound_tcp_listeners(
                        index,
                        inbound,
                        primary_opts,
                        #[cfg(target_os = "linux")]
                        targets.netns_map,
                        targets.tcp_targets,
                    )?;
                }
                Ok(PreSlot::AnyTls)
            }
        }
        InboundProtocolPlan::Hysteria2(_) => {
            #[cfg(not(feature = "transport-hysteria2"))]
            {
                Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "Hysteria 2 inbound requires transport-hysteria2",
                ))
            }
            #[cfg(feature = "transport-hysteria2")]
            {
                let sockets = collect_quic_udp_sockets(
                    inbound,
                    primary_opts,
                    targets.udp_targets,
                    targets.hy2_targets,
                    targets.tuic_targets,
                    #[cfg(target_os = "linux")]
                    targets.netns_map,
                )?;
                if !sockets.is_empty() || !inbound.host_selections().is_empty() {
                    targets.hy2_targets.push(RawHy2Target {
                        slot_index: index,
                        sockets,
                    });
                }
                Ok(PreSlot::Hysteria2)
            }
        }
        InboundProtocolPlan::Tuic(_) => {
            #[cfg(not(feature = "transport-tuic"))]
            {
                Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "TUIC inbound requires transport-tuic",
                ))
            }
            #[cfg(feature = "transport-tuic")]
            {
                let sockets = collect_quic_udp_sockets(
                    inbound,
                    primary_opts,
                    targets.udp_targets,
                    targets.hy2_targets,
                    targets.tuic_targets,
                    #[cfg(target_os = "linux")]
                    targets.netns_map,
                )?;
                if !sockets.is_empty() || !inbound.host_selections().is_empty() {
                    targets.tuic_targets.push(RawTuicTarget {
                        slot_index: index,
                        sockets,
                    });
                }
                Ok(PreSlot::Tuic)
            }
        }
        InboundProtocolPlan::HysteriaRealm(_) => {
            #[cfg(not(feature = "transport-hysteria2"))]
            {
                Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "Hysteria Realm inbound requires transport-hysteria2",
                ))
            }
            #[cfg(feature = "transport-hysteria2")]
            {
                if inbound.has_listener() {
                    push_inbound_tcp_listeners(
                        index,
                        inbound,
                        primary_opts,
                        #[cfg(target_os = "linux")]
                        targets.netns_map,
                        targets.tcp_targets,
                    )?;
                }
                Ok(PreSlot::HysteriaRealm)
            }
        }
        InboundProtocolPlan::Trojan(_) => prepare_trojan_inbound(index, inbound, targets),
        InboundProtocolPlan::Vmess(_) => {
            if inbound.has_listener() {
                let (owns_tcp, owns_udp) = vmess_listener_ownership(inbound.stream());
                push_inbound_tcp_udp_listeners(index, inbound, targets, owns_tcp, owns_udp)?;
            }
            Ok(PreSlot::Vmess)
        }
        InboundProtocolPlan::Shadowsocks(ss_plan) => {
            prepare_shadowsocks_inbound(index, inbound, ss_plan, targets)
        }
        InboundProtocolPlan::VlessReverse(_) => Ok(PreSlot::VlessReverse),
    }
}

pub(super) fn vmess_listener_ownership(
    stream: Option<&weneed_config_adapter::StreamPlan>,
) -> (bool, bool) {
    use weneed_config_adapter::{
        NativeXhttpPlan, StreamNetwork, StreamSecurityPlan, XhttpHttpVersion, XhttpVersions,
    };
    let Some(stream) = stream else {
        return (true, false);
    };
    match stream.network() {
        StreamNetwork::Mkcp | StreamNetwork::Quic => (false, true),
        StreamNetwork::Xhttp => {
            let Some(xhttp) = stream.xhttp() else {
                return (true, false);
            };
            let native_versions = match xhttp.native() {
                Some(NativeXhttpPlan::Inbound { versions, .. }) => Some(versions),
                _ => None,
            };
            let has_h3 = match stream.security() {
                StreamSecurityPlan::Tls(tls) => native_versions.map_or_else(
                    || tls.alpn().iter().any(|alpn| alpn.as_ref() == "h3"),
                    |versions| versions.includes(XhttpHttpVersion::H3),
                ),
                _ => false,
            };
            let has_tcp =
                !has_h3 || native_versions.and_then(XhttpVersions::tcp_versions).is_some();
            (has_tcp, has_h3)
        }
        _ => (true, false),
    }
}

pub(super) fn push_inbound_tcp_udp_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
    owns_tcp: bool,
    owns_udp: bool,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let primary_opts = inbound.socket_options();
    let primary_is_udp_only = inbound.primary_is_udp_only();
    if owns_tcp && inbound.has_ip_tcp_listener() && !primary_is_udp_only {
        push_inbound_tcp_listeners(
            index,
            inbound,
            primary_opts,
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.tcp_targets,
        )?;
        if owns_udp && inbound.has_udp_listener() {
            push_inbound_udp_listeners(
                index,
                inbound,
                primary_opts,
                #[cfg(target_os = "linux")]
                targets.netns_map,
                targets.udp_targets,
                false,
            )?;
        }
    } else if owns_udp && inbound.has_udp_listener() {
        push_inbound_udp_listeners(
            index,
            inbound,
            primary_opts,
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.udp_targets,
            true,
        )?;
    }
    Ok(())
}

pub(super) fn push_inbound_udp_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    primary_opts: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
    udp_targets: &mut UdpTargetsVec,
    include_primary: bool,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let mut opts = UdpPushOpts {
        options: primary_opts,
        #[cfg(target_os = "linux")]
        netns_map,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        is_tproxy: false,
    };
    if include_primary {
        for (addr, acl) in primary_listen_addrs(inbound)? {
            push_unique_udp(index, addr, acl, udp_targets, &mut opts)?;
        }
    }
    for extra in inbound.additional_udp_listeners() {
        let mut extra_opts = UdpPushOpts {
            options: &extra.options,
            #[cfg(target_os = "linux")]
            netns_map: opts.netns_map,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            is_tproxy: false,
        };
        push_unique_udp(
            index,
            extra.address,
            extra.access_control.clone(),
            udp_targets,
            &mut extra_opts,
        )?;
    }
    Ok(())
}

pub(super) fn push_inbound_tcp_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    primary_opts: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
    tcp_targets: &mut Vec<RawInboundTarget>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let mut opts = TcpPushOpts {
        options: primary_opts,
        #[cfg(target_os = "linux")]
        netns_map,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        is_transparent: false,
    };
    for (addr, acl) in primary_listen_addrs(inbound)? {
        push_unique_tcp(index, addr, acl, tcp_targets, &mut opts)?;
    }
    for extra in inbound.additional_tcp_listeners() {
        let mut extra_opts = TcpPushOpts {
            options: &extra.options,
            #[cfg(target_os = "linux")]
            netns_map: opts.netns_map,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            is_transparent: false,
        };
        push_unique_tcp(
            index,
            extra.address,
            extra.access_control.clone(),
            tcp_targets,
            &mut extra_opts,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod a14_primary_udp_only_tests {
    use super::*;

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies A-14 UDP-only primary binding across direct, shadowsocks, and generic inbound helpers"
    )]
    fn a14_udp_only_primary_binds_udp_and_not_tcp_across_direct_ss_and_generic() {
        let cfg = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {
                        "tag": "dir-udp",
                        "protocol": "direct",
                        "listen": {"address": "127.0.0.1", "port": 28101, "networks": ["udp"]},
                        "settings": {"overrideTargets": ["127.0.0.1:5353"]}
                    },
                    {
                        "tag": "dir-tcp",
                        "protocol": "direct",
                        "listen": {"address": "127.0.0.1", "port": 28102, "networks": ["tcp"]},
                        "settings": {"overrideTargets": ["127.0.0.1:8080"]}
                    },
                    {
                        "tag": "dir-both",
                        "protocol": "direct",
                        "listen": {"address": "127.0.0.1", "port": 28103, "networks": ["tcp", "udp"]},
                        "settings": {"overrideTargets": ["127.0.0.1:8080"]}
                    },
                    {
                        "tag": "ss-udp",
                        "protocol": "shadowsocks",
                        "listen": {"address": "127.0.0.1", "port": 28104, "networks": ["udp"]},
                        "settings": {"method": "aes-128-gcm", "password": "secret"}
                    }
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .expect("parse A-14 test config");

        assert!(cfg.inbounds()[0].primary_is_udp_only());
        assert!(!cfg.inbounds()[1].primary_is_udp_only());
        assert!(!cfg.inbounds()[2].primary_is_udp_only());
        assert!(cfg.inbounds()[3].primary_is_udp_only());

        let mut tcp_targets = Vec::new();
        let mut udp_targets = UdpTargetsVec::new();
        let mut hy2_targets = Hy2TargetsVec::new();
        let mut tuic_targets = TuicTargetsVec::new();
        let mut trojan_udp_targets = Vec::new();
        let mut shadowsocks_udp_targets = Vec::new();
        let mut host_selection_groups = Vec::new();
        #[cfg(target_os = "linux")]
        let mut netns_map = raw_outbound::LinuxNetnsMap::default();
        let mut collect = NativeInboundCollect {
            tcp_targets: &mut tcp_targets,
            udp_targets: &mut udp_targets,
            hy2_targets: &mut hy2_targets,
            tuic_targets: &mut tuic_targets,
            trojan_udp_targets: &mut trojan_udp_targets,
            shadowsocks_udp_targets: &mut shadowsocks_udp_targets,
            host_selection_groups: &mut host_selection_groups,
            #[cfg(target_os = "linux")]
            netns_map: &mut netns_map,
        };

        // 1. direct UDP-only -> 0 TCP, 1 UDP
        let InboundProtocolPlan::Direct(ref dir_udp) = *cfg.inbounds()[0].protocol() else {
            panic!("expected direct");
        };
        prepare_direct_inbound(0, &cfg.inbounds()[0], dir_udp, &mut collect).unwrap();
        assert_eq!(collect.tcp_targets.len(), 0);
        #[cfg(feature = "tun-tcp")]
        assert_eq!(collect.udp_targets.len(), 1);
        #[cfg(feature = "tun-tcp")]
        assert_eq!(collect.udp_targets[0].bind_addr.port(), 28101);

        // 2. direct TCP-only -> +1 TCP, +0 UDP
        let InboundProtocolPlan::Direct(ref dir_tcp) = *cfg.inbounds()[1].protocol() else {
            panic!("expected direct");
        };
        prepare_direct_inbound(1, &cfg.inbounds()[1], dir_tcp, &mut collect).unwrap();
        assert_eq!(collect.tcp_targets.len(), 1);
        assert_eq!(collect.tcp_targets[0].bind_addr.port(), 28102);
        #[cfg(feature = "tun-tcp")]
        assert_eq!(collect.udp_targets.len(), 1);

        // 3. direct TCP+UDP -> +1 TCP, +1 UDP
        let InboundProtocolPlan::Direct(ref dir_both) = *cfg.inbounds()[2].protocol() else {
            panic!("expected direct");
        };
        prepare_direct_inbound(2, &cfg.inbounds()[2], dir_both, &mut collect).unwrap();
        assert_eq!(collect.tcp_targets.len(), 2);
        #[cfg(feature = "tun-tcp")]
        assert_eq!(collect.udp_targets.len(), 2);

        // 4. shadowsocks UDP-only -> +0 TCP, +1 shadowsocks UDP
        prepare_trojan_or_ss_listeners(
            3,
            &cfg.inbounds()[3],
            StreamNetwork::Tcp,
            false,
            TrojanOrSsKind::Shadowsocks,
            &mut collect,
        )
        .unwrap();
        assert_eq!(collect.tcp_targets.len(), 2);
        assert_eq!(collect.shadowsocks_udp_targets.len(), 1);
        assert_eq!(collect.shadowsocks_udp_targets[0].bind_addr.port(), 28104);

        // 5. push_inbound_tcp_udp_listeners on UDP-only primary binds UDP only, never TCP.
        let mut generic_tcp = Vec::new();
        let mut generic_udp = UdpTargetsVec::new();
        let mut generic_hy2 = Hy2TargetsVec::new();
        let mut generic_tuic = TuicTargetsVec::new();
        let mut generic_trojan_udp = Vec::new();
        let mut generic_ss_udp = Vec::new();
        let mut generic_hs = Vec::new();
        #[cfg(target_os = "linux")]
        let mut generic_netns = raw_outbound::LinuxNetnsMap::default();
        let mut generic_collect = NativeInboundCollect {
            tcp_targets: &mut generic_tcp,
            udp_targets: &mut generic_udp,
            hy2_targets: &mut generic_hy2,
            tuic_targets: &mut generic_tuic,
            trojan_udp_targets: &mut generic_trojan_udp,
            shadowsocks_udp_targets: &mut generic_ss_udp,
            host_selection_groups: &mut generic_hs,
            #[cfg(target_os = "linux")]
            netns_map: &mut generic_netns,
        };
        push_inbound_tcp_udp_listeners(0, &cfg.inbounds()[0], &mut generic_collect, true, true)
            .unwrap();
        assert!(generic_collect.tcp_targets.is_empty());
        #[cfg(feature = "tun-tcp")]
        assert_eq!(generic_collect.udp_targets.len(), 1);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn transparent_redirect_and_tproxy_prepare_targets() {
        let cfg = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {
                        "tag": "redir-in",
                        "protocol": "redirect",
                        "listen": {"address": "127.0.0.1", "port": 28201}
                    },
                    {
                        "tag": "tproxy-in",
                        "protocol": "tproxy",
                        "listen": {"address": "127.0.0.1", "port": 28202, "networks": ["tcp", "udp"]}
                    }
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .expect("parse transparent Linux/Android config");

        let mut tcp_targets = Vec::new();
        let mut udp_targets = UdpTargetsVec::new();
        let mut hy2_targets = Hy2TargetsVec::new();
        let mut tuic_targets = TuicTargetsVec::new();
        let mut trojan_udp_targets = Vec::new();
        let mut shadowsocks_udp_targets = Vec::new();
        let mut host_selection_groups = Vec::new();
        #[cfg(target_os = "linux")]
        let mut netns_map = raw_outbound::LinuxNetnsMap::default();
        let mut collect = NativeInboundCollect {
            tcp_targets: &mut tcp_targets,
            udp_targets: &mut udp_targets,
            hy2_targets: &mut hy2_targets,
            tuic_targets: &mut tuic_targets,
            trojan_udp_targets: &mut trojan_udp_targets,
            shadowsocks_udp_targets: &mut shadowsocks_udp_targets,
            host_selection_groups: &mut host_selection_groups,
            #[cfg(target_os = "linux")]
            netns_map: &mut netns_map,
        };

        let redir_slot = prepare_native_inbound_entry(0, &cfg.inbounds()[0], &mut collect)
            .expect("redirect inbound must prepare");
        assert!(matches!(redir_slot, PreSlot::Redirect { .. }));
        assert_eq!(collect.tcp_targets.len(), 1);
        assert!(!collect.tcp_targets[0].is_transparent);

        let tp_slot = prepare_native_inbound_entry(1, &cfg.inbounds()[1], &mut collect)
            .expect("tproxy inbound must prepare");
        assert!(matches!(tp_slot, PreSlot::Tproxy { .. }));
        assert_eq!(collect.tcp_targets.len(), 2);
        assert!(collect.tcp_targets[1].is_transparent);
        #[cfg(feature = "tun-tcp")]
        {
            assert_eq!(collect.udp_targets.len(), 1);
            assert!(collect.udp_targets[0].is_tproxy);
        }
    }
}
