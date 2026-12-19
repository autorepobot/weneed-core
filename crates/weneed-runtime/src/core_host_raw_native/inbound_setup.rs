// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::{
    InboundHandlerPlan, InboundProtocolPlan, ProxyProtocolKind, StreamNetwork,
};

#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;
use crate::tcp_outbound::raw::CoreNativeRawSocksPrepareError;

use super::bindings::{PendingHostSelectionGroup, RawInboundTarget, RawUdpTarget};
use super::listeners::{
    TcpPushOpts, UdpPushOpts, prepare_inbound_security, primary_listen_addrs, push_unique_tcp,
    push_unique_udp, queue_host_selections,
};
use super::prepared::PreSlot;

pub(super) struct NativeInboundCollect<'a> {
    pub(super) tcp_targets: &'a mut Vec<RawInboundTarget>,
    pub(super) udp_targets: &'a mut Vec<RawUdpTarget>,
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

fn stream_slot(
    inbound: &InboundHandlerPlan,
    family: StreamTransportProto,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    let network = inbound.stream().map_or(
        StreamNetwork::Tcp,
        weneed_config_adapter::StreamPlan::network,
    );
    validate_stream_transport_feature(family, network)?;
    if network == StreamNetwork::Xhttp
        && inbound.has_udp_listener()
        && !cfg!(feature = "transport-xhttp-h3")
    {
        return Err(CoreNativeRawSocksPrepareError::Unsupported(match family {
            StreamTransportProto::Vless => "VLESS XHTTP H3 inbound requires transport-xhttp-h3",
            StreamTransportProto::Trojan => "Trojan XHTTP H3 inbound requires transport-xhttp-h3",
            StreamTransportProto::Shadowsocks => {
                "Shadowsocks XHTTP H3 inbound requires transport-xhttp-h3"
            }
        }));
    }
    Ok(match family {
        StreamTransportProto::Vless => PreSlot::Vless,
        StreamTransportProto::Trojan => PreSlot::Trojan,
        StreamTransportProto::Shadowsocks => PreSlot::Shadowsocks,
    })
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

pub(super) fn prepare_native_inbound_entry(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<PreSlot, CoreNativeRawSocksPrepareError> {
    use CoreNativeRawSocksPrepareError::Unsupported;
    use InboundProtocolPlan as Plan;

    queue_host_selections(
        index,
        inbound,
        #[cfg(target_os = "linux")]
        targets.netns_map,
        targets.host_selection_groups,
    )?;
    let proxy = |protocol| {
        prepare_inbound_security(inbound, false)
            .map(|security| PreSlot::Proxy { protocol, security })
    };
    let slot = match inbound.protocol() {
        Plan::Socks(_) => proxy(ProxyProtocolKind::Socks)?,
        Plan::Http(_) => proxy(ProxyProtocolKind::Http)?,
        Plan::Mixed(_) => proxy(ProxyProtocolKind::Mixed)?,
        Plan::Direct(_) => PreSlot::Direct,
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos"
        )))]
        Plan::Redirect(_) => {
            return Err(Unsupported(
                "redirect requires Linux, Android, FreeBSD, or macOS",
            ));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Plan::Tproxy(_) => return Err(Unsupported("tproxy requires Linux or Android")),
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos"
        ))]
        Plan::Redirect(_) => return prepare_redirect_inbound(index, inbound, targets),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Plan::Tproxy(tproxy) => return prepare_tproxy_inbound(index, inbound, tproxy, targets),
        Plan::SniRouter(_) => {
            if !inbound.has_listener() || inbound.stream().is_some() {
                return Err(Unsupported("sniRouter inbound requires plain TCP listener"));
            }
            PreSlot::SniRouter
        }
        Plan::Vless(_) => stream_slot(inbound, StreamTransportProto::Vless)?,
        Plan::Vmess(_) => PreSlot::Vmess,
        Plan::Trojan(_) => stream_slot(inbound, StreamTransportProto::Trojan)?,
        Plan::Shadowsocks(_) => stream_slot(inbound, StreamTransportProto::Shadowsocks)?,
        #[cfg(feature = "transport-anytls")]
        Plan::AnyTls(_) => PreSlot::AnyTls,
        #[cfg(not(feature = "transport-anytls"))]
        Plan::AnyTls(_) => return Err(Unsupported("AnyTLS inbound requires transport-anytls")),
        #[cfg(feature = "transport-hysteria2")]
        Plan::Hysteria2(_) => PreSlot::Hysteria2,
        #[cfg(not(feature = "transport-hysteria2"))]
        Plan::Hysteria2(_) => {
            return Err(Unsupported(
                "Hysteria 2 inbound requires transport-hysteria2",
            ));
        }
        #[cfg(feature = "transport-hysteria2")]
        Plan::HysteriaRealm(_) => PreSlot::HysteriaRealm,
        #[cfg(not(feature = "transport-hysteria2"))]
        Plan::HysteriaRealm(_) => {
            return Err(Unsupported(
                "Hysteria Realm inbound requires transport-hysteria2",
            ));
        }
        #[cfg(feature = "transport-tuic")]
        Plan::Tuic(_) => PreSlot::Tuic,
        #[cfg(not(feature = "transport-tuic"))]
        Plan::Tuic(_) => return Err(Unsupported("TUIC inbound requires transport-tuic")),
        #[cfg(feature = "transport-nowhere")]
        Plan::Nowhere(plan) => {
            if plan.has_quic_carrier() && !cfg!(feature = "quic") {
                return Err(Unsupported("Nowhere QUIC inbound requires quic feature"));
            }
            PreSlot::Nowhere
        }
        #[cfg(not(feature = "transport-nowhere"))]
        Plan::Nowhere(_) => return Err(Unsupported("Nowhere inbound requires transport-nowhere")),
        #[cfg(feature = "transport-nowhere")]
        Plan::NowhereEgress(_) => return Ok(PreSlot::NowhereEgress),
        #[cfg(not(feature = "transport-nowhere"))]
        Plan::NowhereEgress(_) => {
            return Err(Unsupported(
                "nowhereEgress inbound requires transport-nowhere",
            ));
        }
        Plan::VlessReverse(_) => return Ok(PreSlot::VlessReverse),
    };
    prepare_physical_listeners(index, inbound, targets)?;
    Ok(slot)
}

/// The compiler has already assigned the physical network of each socket.
/// A physical datagram carrier can forward exclusively TCP traffic.
fn prepare_physical_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    targets: &mut NativeInboundCollect<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    if inbound.has_ip_tcp_listener() && !inbound.primary_is_udp_only() {
        push_inbound_tcp_listeners(
            index,
            inbound,
            inbound.socket_options(),
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.tcp_targets,
        )?;
    }
    if inbound.has_udp_listener() {
        push_inbound_udp_listeners(
            index,
            inbound,
            inbound.socket_options(),
            #[cfg(target_os = "linux")]
            targets.netns_map,
            targets.udp_targets,
            inbound.primary_is_udp_only(),
        )?;
    }
    Ok(())
}

pub(super) fn push_inbound_udp_listeners(
    index: usize,
    inbound: &InboundHandlerPlan,
    primary_opts: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
    udp_targets: &mut Vec<RawUdpTarget>,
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
mod primary_udp_only_tests {
    use super::*;

    #[test]
    fn udp_only_primary_binds_udp_and_not_tcp_across_direct_ss_and_generic() {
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
        .expect("parse physical listener configuration");

        assert!(cfg.inbounds()[0].primary_is_udp_only());
        assert!(!cfg.inbounds()[1].primary_is_udp_only());
        assert!(!cfg.inbounds()[2].primary_is_udp_only());
        assert!(cfg.inbounds()[3].primary_is_udp_only());

        let mut tcp_targets = Vec::new();
        let mut udp_targets = Vec::new();
        let mut host_selection_groups = Vec::new();
        #[cfg(target_os = "linux")]
        let mut netns_map = raw_outbound::LinuxNetnsMap::default();
        let mut collect = NativeInboundCollect {
            tcp_targets: &mut tcp_targets,
            udp_targets: &mut udp_targets,
            host_selection_groups: &mut host_selection_groups,
            #[cfg(target_os = "linux")]
            netns_map: &mut netns_map,
        };

        // 1. direct UDP-only -> 0 TCP, 1 UDP
        assert!(matches!(
            prepare_native_inbound_entry(0, &cfg.inbounds()[0], &mut collect).expect("direct slot"),
            PreSlot::Direct
        ));
        assert_eq!(collect.tcp_targets.len(), 0);
        assert_eq!(collect.udp_targets.len(), 1);
        assert_eq!(collect.udp_targets[0].bind_addr.port(), 28101);

        // 2. direct TCP-only -> +1 TCP, +0 UDP
        assert!(matches!(
            prepare_native_inbound_entry(1, &cfg.inbounds()[1], &mut collect).expect("direct slot"),
            PreSlot::Direct
        ));
        assert_eq!(collect.tcp_targets.len(), 1);
        assert_eq!(collect.tcp_targets[0].bind_addr.port(), 28102);
        assert_eq!(collect.udp_targets.len(), 1);

        // 3. direct TCP+UDP -> +1 TCP, +1 UDP
        assert!(matches!(
            prepare_native_inbound_entry(2, &cfg.inbounds()[2], &mut collect).expect("direct slot"),
            PreSlot::Direct
        ));
        assert_eq!(collect.tcp_targets.len(), 2);
        assert_eq!(collect.udp_targets.len(), 2);

        // All UDP sockets enter the same inventory in physical listener order.
        assert!(matches!(
            prepare_native_inbound_entry(3, &cfg.inbounds()[3], &mut collect)
                .expect("Shadowsocks slot"),
            PreSlot::Shadowsocks
        ));
        assert_eq!(collect.tcp_targets.len(), 2);
        assert_eq!(collect.udp_targets.len(), 3);
        assert_eq!(collect.udp_targets[2].bind_addr.port(), 28104);
        assert_eq!(collect.udp_targets[2].index, 3);

        collect.tcp_targets.clear();
        collect.udp_targets.clear();
        prepare_physical_listeners(0, &cfg.inbounds()[0], &mut collect).expect("UDP-only primary");
        assert!(collect.tcp_targets.is_empty());
        assert_eq!(collect.udp_targets.len(), 1);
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
        let mut udp_targets = Vec::new();
        let mut host_selection_groups = Vec::new();
        #[cfg(target_os = "linux")]
        let mut netns_map = raw_outbound::LinuxNetnsMap::default();
        let mut collect = NativeInboundCollect {
            tcp_targets: &mut tcp_targets,
            udp_targets: &mut udp_targets,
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
        {
            assert_eq!(collect.udp_targets.len(), 1);
            assert!(collect.udp_targets[0].is_tproxy);
        }
    }
}
