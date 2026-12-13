// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(unix)]
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use weneed_config_adapter::{CoreConfigPlan, InboundHandlerPlan};
#[cfg(unix)]
use weneed_reality_server_flight::CancellationToken;

use super::listeners::listeners_collide;
#[cfg(feature = "transport-hysteria2")]
use super::prepared::RawHy2Target;
#[cfg(all(test, feature = "transport-hysteria2"))]
use super::prepared::RawQuicUdpSocketSpec;
#[cfg(feature = "transport-tuic")]
use super::prepared::RawTuicTarget;
#[cfg(feature = "tun-tcp")]
use super::prepared::RawUdpTarget;
use super::prepared::TrojanUdpTarget;

#[cfg(unix)]
pub(super) struct UnixInboundWatch {
    pub(super) path: std::path::PathBuf,
    pub(super) anchor: Arc<crate::listener_socket::UnixAclAnchor>,
    pub(super) slot_stop: CancellationToken,
}

#[cfg(unix)]
pub(super) struct BoundUnixSlotListener {
    pub(super) slot_idx: usize,
    pub(super) listener: std::os::unix::net::UnixListener,
    pub(super) raw_path: Box<str>,
    pub(super) anchor: Option<Arc<crate::listener_socket::UnixAclAnchor>>,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    pub(super) slot_stop: CancellationToken,
}

#[cfg(unix)]
#[allow(
    clippy::too_many_lines,
    reason = "keeps Unix listener ACL verification, budget admission, and session drain in one accept loop"
)]
pub(super) async fn run_unified_unix_listener(
    bound: BoundUnixSlotListener,
    config: Arc<CoreConfigPlan>,
    services: Arc<crate::sni_router::SniRouterServices>,
    auth: Option<crate::socks_async_auth::SocksAsyncAuthHandle>,
    listener_policy: crate::SocksListenerPolicy,
    parent: CancellationToken,
    stop: CancellationToken,
) {
    let BoundUnixSlotListener {
        slot_idx,
        listener: std_listener,
        raw_path,
        anchor,
        options,
        slot_stop: _,
    } = bound;
    let Ok(listener) = tokio::net::UnixListener::from_std(std_listener) else {
        if let Some(ref a) = anchor {
            a.cleanup_owned(std::path::Path::new(&*raw_path));
        }
        return;
    };
    let Some(listener_budget) = services.inbound_budgets.get(slot_idx).map(Arc::clone) else {
        if let Some(ref a) = anchor {
            a.cleanup_owned(std::path::Path::new(&*raw_path));
        }
        return;
    };
    let _listener_lease = match services.slots.get(slot_idx) {
        Some(crate::sni_router::PreparedInboundSlot::Vless(inbound)) => Some(inbound.state.listener()),
        _ => None,
    };
    let session_policy = listener_policy.session();
    let max_active = listener_policy.max_active_sessions();
    let streams = services.resource_budgets.streams.clone();
    let socket_local = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = parent.cancelled() => break,
            () = stop.cancelled() => break,
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if matches!(joined, Some(Err(_))) {
                    break;
                }
            }
            accepted = listener.accept(), if sessions.len() < max_active => {
                match accepted {
                    Ok((mut stream, _addr)) => {
                        let verified_fs = anchor
                            .as_ref()
                            .is_some_and(|a| a.verify_runtime(std::path::Path::new(&*raw_path)));
                        if anchor.is_some() && !verified_fs {
                            services.log_runtime.emit_runtime(
                                weneed_config_adapter::NativeLogLevel::Error,
                                "inbound",
                                &format!(
                                    "inbound unixPath '{raw_path}' ACL/inode verification failed; stopping listener",
                                ),
                            );
                            drop(stream);
                            stop.cancel();
                            break;
                        }
                        if options.accept_proxy_protocol
                            && !options.allow_untrusted_proxy_protocol
                            && !verified_fs
                        {
                            drop(stream);
                            continue;
                        }
                        let Some(outer_permit) = services
                            .resource_budgets
                            .admit_outer_inbound(&listener_budget, None)
                        else {
                            drop(stream);
                            continue;
                        };
                        let admitted_at = Instant::now();
                        let cfg = Arc::clone(&config);
                        let svc = Arc::clone(&services);
                        let auth_c = auth.clone();
                        let st = streams.clone();
                        let cancel = stop.clone();
                        let accept_proxy = options.accept_proxy_protocol;
                        let unix_physical_opts = (!raw_path.starts_with('@')).then(|| options.clone());
                        let unix_acl = verified_fs
                            .then(|| anchor.as_ref().map(Arc::clone))
                            .flatten();
                        let unix_acl_path =
                            unix_acl.is_some().then(|| std::path::PathBuf::from(&*raw_path));
                        sessions.spawn(async move {
                            let _outer_permit = outer_permit;
                            let mut endpoint = crate::proxy_protocol::InboundEndpointContext::unix_local(
                                socket_local,
                                verified_fs,
                            );
                            if let Some(phys_opts) = unix_physical_opts {
                                endpoint = endpoint.with_physical_socket_options(phys_opts);
                            }
                            if let (Some(acl), Some(acl_path)) = (unix_acl, unix_acl_path) {
                                endpoint = endpoint.with_unix_live_acl(acl, acl_path);
                            }
                            if accept_proxy {
                                let hs_timeout = svc
                                    .tcp_dispatcher
                                    .inbound_handshake_timeout(
                                        cfg.inbounds().get(slot_idx).map(InboundHandlerPlan::tag),
                                    )
                                    .unwrap_or_else(|| session_policy.handshake().timeout());
                                let deadline = admitted_at + hs_timeout;
                                let Ok(hdr) = crate::proxy_protocol::read_proxy_protocol_header(
                                    &mut stream,
                                    deadline,
                                    &cancel,
                                )
                                .await
                                else {
                                    return;
                                };
                                endpoint = endpoint.with_proxy_header(hdr);
                            }
                            let _ = crate::sni_router::dispatch_stream_to_slot(
                                crate::listener_socket::InboundStreamIo::Unix(stream),
                                Vec::new(),
                                endpoint,
                                slot_idx,
                                true,
                                auth_c.as_ref(),
                                &cfg,
                                &svc,
                                svc.tcp_dispatcher.as_ref(),
                                admitted_at,
                                session_policy,
                                &cancel,
                                &(),
                                &st,
                            )
                            .await;
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
    }
    sessions.shutdown().await;
    if let Some(ref a) = anchor {
        a.cleanup_owned(std::path::Path::new(&*raw_path));
    }
}

pub(super) struct UdpCollisionBuckets<'a> {
    pub(super) trojan: &'a [TrojanUdpTarget],
    pub(super) shadowsocks: &'a [TrojanUdpTarget],
    #[cfg(feature = "tun-tcp")]
    pub(super) standard: &'a [RawUdpTarget],
    #[cfg(feature = "transport-hysteria2")]
    pub(super) hy2: &'a [RawHy2Target],
    #[cfg(feature = "transport-tuic")]
    pub(super) tuic: &'a [RawTuicTarget],
}

pub(super) fn udp_listener_collides_any_bucket(
    netns_name: Option<&str>,
    addr: SocketAddr,
    dual: bool,
    buckets: &UdpCollisionBuckets<'_>,
) -> bool {
    let collides = buckets.trojan.iter().any(|prev| {
        listeners_collide(
            prev.options.netns.as_deref(),
            prev.bind_addr,
            prev.options.dual_stack.unwrap_or(false),
            netns_name,
            addr,
            dual,
        )
    }) || buckets.shadowsocks.iter().any(|prev| {
        listeners_collide(
            prev.options.netns.as_deref(),
            prev.bind_addr,
            prev.options.dual_stack.unwrap_or(false),
            netns_name,
            addr,
            dual,
        )
    });
    #[cfg(feature = "tun-tcp")]
    let collides = collides || buckets.standard.iter().any(|prev| {
            listeners_collide(
                prev.options.netns.as_deref(),
                prev.bind_addr,
                prev.options.dual_stack.unwrap_or(false),
                netns_name,
                addr,
                dual,
            )
        });
    #[cfg(feature = "transport-hysteria2")]
    let collides = collides || buckets.hy2.iter().any(|target| {
            target.sockets.iter().any(|prev| {
                listeners_collide(
                    prev.options.netns.as_deref(),
                    prev.bind_addr,
                    prev.options.dual_stack.unwrap_or(false),
                    netns_name,
                    addr,
                    dual,
                )
            })
        });
    #[cfg(feature = "transport-tuic")]
    let collides = collides || buckets.tuic.iter().any(|target| {
            target.sockets.iter().any(|prev| {
                listeners_collide(
                    prev.options.netns.as_deref(),
                    prev.bind_addr,
                    prev.options.dual_stack.unwrap_or(false),
                    netns_name,
                    addr,
                    dual,
                )
            })
        });
    collides
}

#[cfg(test)]
mod udp_listener_collision_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    fn opts(netns: Option<&str>, dual_stack: Option<bool>) -> weneed_config_adapter::InboundSocketOptions {
        weneed_config_adapter::InboundSocketOptions {
            netns: netns.map(Box::from),
            dual_stack,
            ..Default::default()
        }
    }

    #[test]
    fn cross_bucket_udp_collisions_detected_and_different_netns_allowed() {
        let addr_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
        let addr_v6_any = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 4433, 0, 0));
        let addr_other_port = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4434));

        let trojan_bucket = vec![TrojanUdpTarget {
            index: 0,
            bind_addr: addr_v4,
            access_control: None,
            options: opts(None, None),
            #[cfg(target_os = "linux")]
            netns: None,
        }];
        let ss_bucket = vec![TrojanUdpTarget {
            index: 1,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5500)),
            access_control: None,
            options: opts(Some("ns-a"), None),
            #[cfg(target_os = "linux")]
            netns: None,
        }];
        #[cfg(feature = "tun-tcp")]
        let std_bucket: Vec<RawUdpTarget> = Vec::new();
        #[cfg(feature = "transport-hysteria2")]
        let hy2_bucket = vec![RawHy2Target {
            slot_index: 2,
            sockets: vec![RawQuicUdpSocketSpec {
                bind_addr: addr_v6_any,
                access_control: None,
                options: opts(None, Some(true)),
                #[cfg(target_os = "linux")]
                netns: None,
            }],
        }];
        #[cfg(feature = "transport-tuic")]
        let tuic_bucket: Vec<RawTuicTarget> = Vec::new();

        let buckets = UdpCollisionBuckets {
            trojan: &trojan_bucket,
            shadowsocks: &ss_bucket,
            #[cfg(feature = "tun-tcp")]
            standard: &std_bucket,
            #[cfg(feature = "transport-hysteria2")]
            hy2: &hy2_bucket,
            #[cfg(feature = "transport-tuic")]
            tuic: &tuic_bucket,
        };

        // 1. Direct collision with Trojan bucket.
        assert!(udp_listener_collides_any_bucket(None, addr_v4, false, &buckets));

        // 2. Cross-family dual-stack collision with Hy2 bucket ([::]:4433 vs 127.0.0.1:4433).
        #[cfg(feature = "transport-hysteria2")]
        assert!(udp_listener_collides_any_bucket(
            None,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 4433)),
            false,
            &UdpCollisionBuckets {
                trojan: &[],
                shadowsocks: &ss_bucket,
                #[cfg(feature = "tun-tcp")]
                standard: &std_bucket,
                hy2: &hy2_bucket,
                #[cfg(feature = "transport-tuic")]
                tuic: &tuic_bucket,
            },
        ));

        // 3. Same IP:port in a different netns does NOT collide.
        assert!(!udp_listener_collides_any_bucket(
            Some("ns-b"),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5500)),
            false,
            &buckets,
        ));

        // 4. Different port in same netns does NOT collide.
        assert!(!udp_listener_collides_any_bucket(
            None,
            addr_other_port,
            false,
            &buckets,
        ));
    }
}
