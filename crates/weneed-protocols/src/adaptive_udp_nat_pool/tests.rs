// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Barrier, mpsc};
use weneed_config_adapter::{
    NativeTunUdpNatPlan, NativeTunUdpNatPolicy, UdpAssociationMode,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, Host, InboundPrincipal, Network};

use super::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply,
    reserve_inbound_udp_nat_session,
};
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    BoundServerDirectUdpSocket, PreopenedMultiTargetUdp, PreopenedRouteCancel,
    PreopenedUdpRoutePlanner,
    ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter, ServerDirectUdpBindRequest,
    ServerProxyUdpAssociation, ServerUdpOutboundKind, ServerUdpRoutePlan, ServerUdpRouteRequest,
    UdpDispatcher, UdpDispatchError, UdpOpen, UdpRouteBucket,
};

#[derive(Clone, Default)]
struct RouteOverrideRule {
    outbound_index: usize,
    mapping: Option<NativeTunUdpNatPolicy>,
    filtering: Option<NativeTunUdpNatPolicy>,
    override_dest: Option<Destination>,
    proxy_multi_target: bool,
    udp_disable_domain_unmapping: bool,
}

struct LocalAdaptiveTestDispatcher {
    epoch: AtomicU64,
    sources: Mutex<HashMap<SocketAddr, IpAddr>>,
    hosts: Mutex<HashMap<String, IpAddr>>,
    overrides: Mutex<HashMap<String, RouteOverrideRule>>,
    proxy_open_modes: Mutex<Vec<bool>>,
    proxy_closes: Arc<AtomicU64>,
}

impl LocalAdaptiveTestDispatcher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            epoch: AtomicU64::new(1),
            sources: Mutex::new(HashMap::new()),
            hosts: Mutex::new(HashMap::new()),
            overrides: Mutex::new(HashMap::new()),
            proxy_open_modes: Mutex::new(Vec::new()),
            proxy_closes: Arc::new(AtomicU64::new(0)),
        })
    }

    fn set_host(&self, domain: &str, ip: IpAddr) {
        self.hosts
            .lock()
            .unwrap()
            .insert(domain.to_ascii_lowercase(), ip);
    }

    fn set_override(&self, match_host: &str, rule: RouteOverrideRule) {
        self.overrides
            .lock()
            .unwrap()
            .insert(match_host.to_ascii_lowercase(), rule);
    }

    fn bump_epoch(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

struct ChannelMultiReader(mpsc::Receiver<(Destination, Vec<u8>)>);

impl ProtocolMultiTargetUdpReader for ChannelMultiReader {
    fn recv_with_addr(
        &mut self,
    ) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(async move {
            self.0
                .recv()
                .await
                .ok_or(UdpDispatchError::Io(std::io::ErrorKind::UnexpectedEof))
        })
    }
}

struct EchoMultiWriter {
    replies: Option<mpsc::Sender<(Destination, Vec<u8>)>>,
    closes: Arc<AtomicU64>,
}

impl ProtocolMultiTargetUdpWriter for EchoMultiWriter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        let target = target.clone();
        let data = payload.to_vec();
        Box::pin(async move {
            let Some(tx) = self.replies.as_ref() else {
                return Err(UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe));
            };
            tx.send((target, data))
                .await
                .map_err(|_| UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe))
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.replies = None;
            self.closes.fetch_add(1, Ordering::Release);
            Ok(())
        })
    }
}

impl UdpDispatcher for LocalAdaptiveTestDispatcher {
    fn open_destination<'a>(
        &'a self,
        _req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn group_selection_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn plan_server_udp_route<'a>(
        &'a self,
        request: ServerUdpRouteRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        Box::pin(async move {
            let host_key = match request.logical.host() {
                Host::Ip(ip) => ip.to_string(),
                Host::Domain(dom) => dom.as_str().to_ascii_lowercase(),
            };
            let rule = self.overrides.lock().unwrap().get(&host_key).cloned();
            let outbound_index = rule.as_ref().map_or(0, |r| r.outbound_index);
            let mapping = rule
                .as_ref()
                .and_then(|r| r.mapping)
                .unwrap_or(request.base_mapping);
            let filtering = rule
                .as_ref()
                .and_then(|r| r.filtering)
                .unwrap_or(request.base_filtering);
            let effective_target = rule
                .as_ref()
                .and_then(|r| r.override_dest.clone())
                .unwrap_or_else(|| request.logical.clone());

            let udp_disable_domain_unmapping = rule
                .as_ref()
                .is_some_and(|r| r.udp_disable_domain_unmapping);
            if rule.as_ref().is_some_and(|r| r.proxy_multi_target) {
                return Ok(Some(ServerUdpRoutePlan {
                    bucket: UdpRouteBucket {
                        outbound_index,
                        mapping,
                        filtering,
                    },
                    effective_target,
                    outbound_kind: ServerUdpOutboundKind::Proxy {
                        group_cancel: None,
                        supports_multi_target: true,
                        assoc_mode: UdpAssociationMode::Auto,
                    },
                    resolver_scope: request.scope,
                    udp_timeout_secs_override: None,
                    udp_disable_domain_unmapping,
                }));
            }

            let resolved_ip = match effective_target.host() {
                Host::Ip(ip) => *ip,
                Host::Domain(dom) => *self
                    .hosts
                    .lock()
                    .unwrap()
                    .get(&dom.as_str().to_ascii_lowercase())
                    .ok_or(UdpDispatchError::Io(std::io::ErrorKind::AddrNotAvailable))?,
            };
            let real_remote = SocketAddr::new(resolved_ip, effective_target.port());
            let source = self.sources.lock().expect("source policy").get(&real_remote).copied();
            let binding = weneed_platform_net::PlatformNetwork::default()
                .udp_egress_selector(None)
                .select(resolved_ip, source)
                .map_err(UdpDispatchError::Platform)?;
            Ok(Some(ServerUdpRoutePlan {
                bucket: UdpRouteBucket {
                    outbound_index,
                    mapping,
                    filtering,
                },
                effective_target,
                outbound_kind: ServerUdpOutboundKind::Direct {
                    real_remote,
                    binding: crate::udp_hooks::ServerDirectUdpBinding {
                        egress: binding,
                        group_cancel: None,
                    },
                    route_udp_noise: None,
                    udp_connect: false,
                },
                resolver_scope: request.scope,
                udp_timeout_secs_override: None,
                udp_disable_domain_unmapping,
            }))
        })
    }

    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        request: ServerDirectUdpBindRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        Box::pin(async move {
            let bind_ip = if request.real_remote.is_ipv6() {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            };
            let socket = UdpSocket::bind(SocketAddr::new(request.binding.egress.source().unwrap_or(bind_ip), 0)).await?;
            Ok(BoundServerDirectUdpSocket {
                socket: Arc::new(socket),
                lease: None,
                permit: None,
                authority: None,
                egress_filter: None,
                udp_noise: None,
            })
        })
    }

    fn open_server_proxy_udp_association<'a>(
        &'a self,
        req: crate::udp_hooks::UdpOutboundOpenRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
        self.proxy_open_modes
            .lock()
            .unwrap()
            .push(req.allow_multi_target);
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(32);
            Ok(ServerProxyUdpAssociation::MultiTarget {
                reader: Box::new(ChannelMultiReader(rx)),
                writer: Box::new(EchoMultiWriter {
                    replies: Some(tx),
                    closes: Arc::clone(&self.proxy_closes),
                }),
                stream: None,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_first_packets_share_the_opening_association() {
    const CLIENTS: u8 = 16;
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    dispatcher.set_override(
        "association.test",
        RouteOverrideRule {
            outbound_index: 1,
            proxy_multi_target: true,
            ..RouteOverrideRule::default()
        },
    );
    let (pool, mut replies) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher.clone(),
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));
    let start = Arc::new(Barrier::new(usize::from(CLIENTS)));
    let target = domain_dest("association.test", 443);
    let mut tasks = tokio::task::JoinSet::new();
    for id in 0..CLIENTS {
        let pool = Arc::clone(&pool);
        let start = Arc::clone(&start);
        let target = target.clone();
        tasks.spawn(async move {
            start.wait().await;
            pool.send_to(target, vec![id]).await.expect("queue packet");
        });
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(next) = tasks.join_next().await {
            next.expect("packet sender");
        }
        let mut seen = Vec::new();
        for _ in 0..CLIENTS {
            let reply = replies.recv().await.expect("association remains open");
            assert_eq!(reply.source, target);
            assert_eq!(reply.payload.len(), 1);
            seen.push(reply.payload[0]);
        }
        seen.sort_unstable();
        assert_eq!(seen, (0..CLIENTS).collect::<Vec<_>>());
        let ((), ()) = tokio::join!(pool.close(), pool.close());
    })
    .await
    .expect("concurrent first packets and both close callers must complete");
    assert_eq!(
        dispatcher.proxy_open_modes.lock().expect("open modes").len(),
        1
    );
    assert_eq!(dispatcher.proxy_closes.load(Ordering::Acquire), 1);
    assert_eq!(pool.active_proxy_tasks(), 0);
    assert_eq!(pool.stats_snapshot().proxy_close_errors, 0);
    assert_eq!(pool.stats_snapshot().proxy_close_timeouts, 0);
}

#[tokio::test]
async fn closing_pool_finishes_the_active_multi_target_writer_once() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let closes = Arc::clone(&dispatcher.proxy_closes);
    dispatcher.set_override(
        "association.test",
        RouteOverrideRule {
            outbound_index: 1,
            proxy_multi_target: true,
            ..RouteOverrideRule::default()
        },
    );
    let (pool, mut replies) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));
    let target = domain_dest("association.test", 443);
    pool.send_to(target.clone(), Vec::new())
        .await
        .expect("submit empty datagram");
    let reply = recv_reply_timeout(&mut replies, Duration::from_secs(20))
        .await
        .expect("writer delivered the datagram");
    assert_eq!(reply.source, target);
    assert_eq!(reply.payload, b"");
    assert_eq!(closes.load(Ordering::Acquire), 0);
    pool.close().await;
    pool.close().await;
    assert_eq!(pool.active_proxy_tasks(), 0);
    assert_eq!(closes.load(Ordering::Acquire), 1);
}

fn ip_dest(ip: IpAddr, port: u16) -> Destination {
    Destination::new(Network::Udp, Host::Ip(ip), port)
}

fn domain_dest(domain: &str, port: u16) -> Destination {
    Destination::new(
        Network::Udp,
        Host::Domain(DomainName::from_hostname(domain).expect("valid domain")),
        port,
    )
}

async fn recv_reply_timeout(
    rx: &mut mpsc::Receiver<AdaptiveUdpReply>,
    timeout: Duration,
) -> Option<AdaptiveUdpReply> {
    tokio::time::timeout(timeout, rx.recv()).await.ok().flatten()
}

#[tokio::test]
async fn endpoint_independent_mapping_shares_only_an_equivalent_binding() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let mut listeners = Vec::new();
    for _ in 0..3 {
        listeners.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("receiver"));
    }
    let selected = listeners[1].local_addr().expect("selected receiver");
    dispatcher.sources.lock().expect("source policy").insert(
        selected, IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    let (pool, _rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher, None, None, None, None, InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(), CancellationToken::new(),
    ));
    let mut observed = Vec::new();
    for (payload, index) in [0, 1, 2, 1].into_iter().enumerate() {
        let listener = &listeners[index];
        let addr = listener.local_addr().expect("destination");
        let byte = u8::try_from(payload).expect("short sequence");
        pool.send_to(ip_dest(addr.ip(), addr.port()), vec![byte]).await.expect("send");
        let mut buf = [0; 2];
        let (length, peer) = tokio::time::timeout(Duration::from_secs(30), listener.recv_from(&mut buf))
            .await.expect("delivery bound").expect("datagram");
        assert_eq!(&buf[..length], &[byte]);
        observed.push(peer);
    }
    assert_eq!(observed[0], observed[2]);
    assert_eq!(observed[1], observed[3]);
    assert_ne!(observed[0], observed[1]);
    assert_eq!(pool.stats_snapshot().active_direct_sockets, 2);
    pool.close().await;
    assert_eq!(pool.stats_snapshot().active_direct_sockets, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eim_shared_egress_port_and_eif_data_unmapped() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let cancel = CancellationToken::new();
    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        cancel,
    ));

    let t1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let t1_addr = t1.local_addr().unwrap();
    let t2_addr = t2.local_addr().unwrap();
    let stranger_addr = stranger.local_addr().unwrap();

    pool.send_to(ip_dest(t1_addr.ip(), t1_addr.port()), b"hi-1".to_vec())
        .await
        .unwrap();
    pool.send_to(ip_dest(t2_addr.ip(), t2_addr.port()), b"hi-2".to_vec())
        .await
        .unwrap();

    let mut buf1 = [0u8; 64];
    let mut buf2 = [0u8; 64];
    let (n1, src1) = tokio::time::timeout(Duration::from_secs(2), t1.recv_from(&mut buf1))
        .await
        .unwrap()
        .unwrap();
    let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), t2.recv_from(&mut buf2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf1[..n1], b"hi-1");
    assert_eq!(&buf2[..n2], b"hi-2");
    assert_eq!(src1, src2, "EIM must share the exact same egress UDP port");

    // Unsolicited third-party peer sends to the mapped egress port -> EIF DATA_UNMAPPED delivery.
    stranger.send_to(b"unsolicited-eif", src1).await.unwrap();
    let reply = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("EIF must allow unsolicited stranger datagram");
    assert_eq!(reply.source, ip_dest(stranger_addr.ip(), stranger_addr.port()));
    assert_eq!(reply.payload, b"unsolicited-eif");

    let stats = pool.stats_snapshot();
    assert_eq!(stats.active_direct_sockets, 1);
    assert_eq!(stats.unmapped_replies, 1);

    pool.close().await;
    assert_eq!(pool.active_direct_sockets(), 0);
    assert_eq!(pool.active_reader_tasks(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filtering_matrix_adf_and_apdf() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();

    // 1) ADF: same IP different port allowed (DATA_UNMAPPED), stranger IP dropped.
    let (adf_pool, mut adf_rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan {
            mapping: NativeTunUdpNatPolicy::EndpointIndependent,
            filtering: NativeTunUdpNatPolicy::AddressDependent,
            max_sessions: None,
        },
        CancellationToken::new(),
    ));
    let t_main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t_same_ip_other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t_stranger_ip = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let main_addr = t_main.local_addr().unwrap();
    let other_port_addr = t_same_ip_other_port.local_addr().unwrap();

    adf_pool
        .send_to(ip_dest(main_addr.ip(), main_addr.port()), b"adf".to_vec())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (_, mapped_adf) = t_main.recv_from(&mut buf).await.unwrap();

    t_stranger_ip
        .send_to(b"blocked-ip", mapped_adf)
        .await
        .unwrap();
    assert!(
        recv_reply_timeout(&mut adf_rx, Duration::from_millis(180))
            .await
            .is_none(),
        "ADF must silently drop stranger IP"
    );
    t_same_ip_other_port
        .send_to(b"allowed-same-ip", mapped_adf)
        .await
        .unwrap();
    let r = recv_reply_timeout(&mut adf_rx, Duration::from_secs(2))
        .await
        .expect("ADF must allow same IP different port via DATA_UNMAPPED");
    assert_eq!(r.source, ip_dest(other_port_addr.ip(), other_port_addr.port()));
    assert_eq!(r.payload, b"allowed-same-ip");
    assert!(adf_pool.stats_snapshot().filtered_drops >= 1);
    adf_pool.close().await;

    // 2) APDF: both stranger IP and same-IP different-port dropped; exact endpoint allowed.
    let (strict_pool, mut strict_rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan {
            mapping: NativeTunUdpNatPolicy::EndpointIndependent,
            filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
            max_sessions: None,
        },
        CancellationToken::new(),
    ));
    strict_pool
        .send_to(ip_dest(main_addr.ip(), main_addr.port()), b"apdf".to_vec())
        .await
        .unwrap();
    let (_, mapped_strict) = t_main.recv_from(&mut buf).await.unwrap();

    t_stranger_ip
        .send_to(b"blocked-ip", mapped_strict)
        .await
        .unwrap();
    t_same_ip_other_port
        .send_to(b"blocked-port", mapped_strict)
        .await
        .unwrap();
    assert!(
        recv_reply_timeout(&mut strict_rx, Duration::from_millis(180))
            .await
            .is_none(),
        "APDF must block both stranger IP and same-IP different-port"
    );
    t_main.send_to(b"exact-ok", mapped_strict).await.unwrap();
    let exact = recv_reply_timeout(&mut strict_rx, Duration::from_secs(2))
        .await
        .expect("APDF must allow exact contacted endpoint");
    assert_eq!(exact.source, ip_dest(main_addr.ip(), main_addr.port()));
    assert_eq!(exact.payload, b"exact-ok");
    strict_pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mapping_matrix_adm_and_apdm() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let t_a1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t_a2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_ip_peer = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let a1 = t_a1.local_addr().unwrap();
    let a2 = t_a2.local_addr().unwrap();
    let other_ip_addr = other_ip_peer.local_addr().unwrap();

    // ADM: same IP shares port across ports; different IP gets different port.
    let (adm_pool, _rx1) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan {
            mapping: NativeTunUdpNatPolicy::AddressDependent,
            filtering: NativeTunUdpNatPolicy::EndpointIndependent,
            max_sessions: None,
        },
        CancellationToken::new(),
    ));
    adm_pool
        .send_to(ip_dest(a1.ip(), a1.port()), b"1".to_vec())
        .await
        .unwrap();
    adm_pool
        .send_to(ip_dest(a2.ip(), a2.port()), b"2".to_vec())
        .await
        .unwrap();
    adm_pool
        .send_to(
            ip_dest(other_ip_addr.ip(), other_ip_addr.port()),
            b"3".to_vec(),
        )
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let (_, src_a1) = t_a1.recv_from(&mut buf).await.unwrap();
    let (_, src_a2) = t_a2.recv_from(&mut buf).await.unwrap();
    let (_, src_other_ip) = other_ip_peer.recv_from(&mut buf).await.unwrap();
    assert_eq!(src_a1.port(), src_a2.port(), "ADM shares port for same IP");
    assert_ne!(
        src_a1.port(),
        src_other_ip.port(),
        "ADM splits port for different IP"
    );
    adm_pool.close().await;

    // APDM: different port on same IP gets different egress port.
    let (port_dep_pool, _rx2) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan {
            mapping: NativeTunUdpNatPolicy::AddressAndPortDependent,
            filtering: NativeTunUdpNatPolicy::EndpointIndependent,
            max_sessions: None,
        },
        CancellationToken::new(),
    ));
    port_dep_pool
        .send_to(ip_dest(a1.ip(), a1.port()), b"1".to_vec())
        .await
        .unwrap();
    port_dep_pool
        .send_to(ip_dest(a2.ip(), a2.port()), b"2".to_vec())
        .await
        .unwrap();
    let (_, mapped_first) = t_a1.recv_from(&mut buf).await.unwrap();
    let (_, mapped_second) = t_a2.recv_from(&mut buf).await.unwrap();
    assert_ne!(
        mapped_first.port(),
        mapped_second.port(),
        "APDM must allocate distinct egress port per (IP, port)"
    );
    port_dep_pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_domain_collision_isolation_and_reverse_order_replies() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    dispatcher.set_host("cdn-a.test", target_addr.ip());
    dispatcher.set_host("cdn-b.test", target_addr.ip());

    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));

    pool.send_to(domain_dest("cdn-a.test", target_addr.port()), b"req-a".to_vec())
        .await
        .unwrap();
    pool.send_to(domain_dest("cdn-b.test", target_addr.port()), b"req-b".to_vec())
        .await
        .unwrap();

    let mut buf = [0u8; 64];
    let (n1, src_a) = target.recv_from(&mut buf).await.unwrap();
    let p1 = buf[..n1].to_vec();
    let (n2, src_b) = target.recv_from(&mut buf).await.unwrap();
    let p2 = buf[..n2].to_vec();
    assert_ne!(src_a, src_b, "colliding domains must receive isolated egress sockets");

    let (addr_a, addr_b) = if p1 == b"req-a" {
        assert_eq!(p2, b"req-b");
        (src_a, src_b)
    } else {
        assert_eq!(p1, b"req-b");
        assert_eq!(p2, b"req-a");
        (src_b, src_a)
    };

    // Reply in reverse order: B first, then A.
    target.send_to(b"resp-b", addr_b).await.unwrap();
    let r1 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r1.source, domain_dest("cdn-b.test", target_addr.port()));
    assert_eq!(r1.payload, b"resp-b");

    target.send_to(b"resp-a", addr_a).await.unwrap();
    let r2 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r2.source, domain_dest("cdn-a.test", target_addr.port()));
    assert_eq!(r2.payload, b"resp-a");

    assert_eq!(pool.stats_snapshot().total_isolated_sockets_created, 1);
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_and_literal_ip_collision_both_orders() {
    for domain_first in [true, false] {
        let dispatcher = LocalAdaptiveTestDispatcher::new();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        dispatcher.set_host("cdn.test", target_addr.ip());

        let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
            dispatcher,
            None,
            None,
            None,
            None,
            InboundPrincipal::default(),
            NativeTunUdpNatPlan::default(),
            CancellationToken::new(),
        ));

        let d_dom = domain_dest("cdn.test", target_addr.port());
        let d_ip = ip_dest(target_addr.ip(), target_addr.port());
        if domain_first {
            pool.send_to(d_dom.clone(), b"dom".to_vec()).await.unwrap();
            pool.send_to(d_ip.clone(), b"ip".to_vec()).await.unwrap();
        } else {
            pool.send_to(d_ip.clone(), b"ip".to_vec()).await.unwrap();
            pool.send_to(d_dom.clone(), b"dom".to_vec()).await.unwrap();
        }

        let mut buf = [0u8; 32];
        let mut by_tag = HashMap::new();
        for _ in 0..2 {
            let (n, src) = target.recv_from(&mut buf).await.unwrap();
            by_tag.insert(buf[..n].to_vec(), src);
        }
        let dom_src = by_tag[&b"dom".to_vec()];
        let ip_src = by_tag[&b"ip".to_vec()];
        assert_ne!(dom_src, ip_src);

        // Reply in opposite order of arrival.
        target.send_to(b"r-ip", ip_src).await.unwrap();
        let r1 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(r1.source, d_ip);
        assert_eq!(r1.payload, b"r-ip");

        target.send_to(b"r-dom", dom_src).await.unwrap();
        let r2 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(r2.source, d_dom);
        assert_eq!(r2.payload, b"r-dom");

        pool.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_override_anti_swallowing_and_epoch_invalidation() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let t_open = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t_strict = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let open_addr = t_open.local_addr().unwrap();
    let strict_addr = t_strict.local_addr().unwrap();

    dispatcher.set_host("strict.test", strict_addr.ip());
    dispatcher.set_host("switch.test", open_addr.ip());
    dispatcher.set_override(
        "strict.test",
        RouteOverrideRule {
            outbound_index: 0,
            mapping: Some(NativeTunUdpNatPolicy::AddressAndPortDependent),
            filtering: Some(NativeTunUdpNatPolicy::AddressAndPortDependent),
            override_dest: None,
            proxy_multi_target: false,
            udp_disable_domain_unmapping: false,
        },
    );

    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));

    // Open default EIM/EIF mapping first.
    let o1 = pool
        .send_to(ip_dest(open_addr.ip(), open_addr.port()), b"open".to_vec())
        .await
        .unwrap();
    assert_eq!(o1.outbound_index, 0);
    let mut buf = [0u8; 32];
    let (_, open_egress) = t_open.recv_from(&mut buf).await.unwrap();

    // Next packet in same session hits stricter route `udpNat` override -> MUST NOT be swallowed!
    pool.send_to(
        domain_dest("strict.test", strict_addr.port()),
        b"strict".to_vec(),
    )
    .await
    .unwrap();
    let (_, strict_egress) = t_strict.recv_from(&mut buf).await.unwrap();
    assert_ne!(
        open_egress, strict_egress,
        "stricter route udpNat bucket must never be swallowed by default EIM socket"
    );

    // Stranger packet to strict egress port MUST be dropped by APDF, while open egress accepts it.
    stranger
        .send_to(b"blocked-strict", strict_egress)
        .await
        .unwrap();
    assert!(
        recv_reply_timeout(&mut rx, Duration::from_millis(180))
            .await
            .is_none()
    );
    stranger.send_to(b"allowed-open", open_egress).await.unwrap();
    let r = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r.payload, b"allowed-open");

    // Epoch bump switches `switch.test` to outbound_index = 2.
    let before = pool
        .send_to(domain_dest("switch.test", open_addr.port()), b"v1".to_vec())
        .await
        .unwrap();
    assert_eq!(before.outbound_index, 0);

    dispatcher.set_override(
        "switch.test",
        RouteOverrideRule {
            outbound_index: 2,
            mapping: None,
            filtering: None,
            override_dest: None,
            proxy_multi_target: false,
            udp_disable_domain_unmapping: false,
        },
    );
    dispatcher.bump_epoch();
    let after = pool
        .send_to(domain_dest("switch.test", open_addr.port()), b"v2".to_vec())
        .await
        .unwrap();
    assert_eq!(after.outbound_index, 2);

    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_override_address_port_restores_original_destination_direct_and_proxy() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let direct_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_target.local_addr().unwrap();

    dispatcher.set_override(
        "orig-direct.test",
        RouteOverrideRule {
            outbound_index: 0,
            mapping: None,
            filtering: None,
            override_dest: Some(ip_dest(direct_addr.ip(), direct_addr.port())),
            proxy_multi_target: false,
            udp_disable_domain_unmapping: false,
        },
    );
    dispatcher.set_override(
        "orig-proxy.test",
        RouteOverrideRule {
            outbound_index: 1,
            mapping: None,
            filtering: None,
            override_dest: Some(domain_dest("rewritten-proxy.test", 8443)),
            proxy_multi_target: true,
            udp_disable_domain_unmapping: false,
        },
    );

    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));

    let orig_direct = domain_dest("orig-direct.test", 443);
    pool.send_to(orig_direct.clone(), b"d-req".to_vec())
        .await
        .unwrap();
    let mut buf = [0u8; 32];
    let (_, src) = direct_target.recv_from(&mut buf).await.unwrap();
    direct_target.send_to(b"d-rep", src).await.unwrap();
    let r_direct = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r_direct.source, orig_direct);
    assert_eq!(r_direct.payload, b"d-rep");

    let orig_proxy = domain_dest("orig-proxy.test", 443);
    pool.send_to(orig_proxy.clone(), b"p-req".to_vec())
        .await
        .unwrap();
    let r_proxy = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r_proxy.source, orig_proxy);
    assert_eq!(r_proxy.payload, b"p-req");
    assert_eq!(r_proxy.outbound_index, 1);

    pool.close().await;
    assert_eq!(pool.active_direct_sockets(), 0);
    assert_eq!(pool.active_reader_tasks(), 0);
    assert_eq!(pool.active_proxy_tasks(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_collision_burst_max_sessions_cap_and_zero_leak_close() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let target = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let target_addr = target.local_addr().unwrap();
    for i in 0..8 {
        dispatcher.set_host(&format!("cdn-{i}.test"), target_addr.ip());
    }

    let budgets = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits::default());
    let plan = NativeTunUdpNatPlan {
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::EndpointIndependent,
        max_sessions: Some(2),
    };
    let permit1 = reserve_inbound_udp_nat_session(Some(&budgets), "in-test", plan).unwrap();
    let permit2 = reserve_inbound_udp_nat_session(Some(&budgets), "in-test", plan).unwrap();
    assert!(
        reserve_inbound_udp_nat_session(Some(&budgets), "in-test", plan).is_err(),
        "3rd session must be rejected by per-inbound maxSessions = 2"
    );
    assert_eq!(budgets.inbound_udp_session_occupied("in-test"), 2);
    drop(permit2);
    assert_eq!(budgets.inbound_udp_session_occupied("in-test"), 1);

    let (pool, mut rx) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            dispatcher,
            Some(Arc::clone(&budgets)),
            None,
            None,
            None,
            InboundPrincipal::default(),
            plan,
            CancellationToken::new(),
        )
        .with_session_permit(permit1),
    );

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for i in 0..8 {
        let p = Arc::clone(&pool);
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            p.send_to(
                domain_dest(&format!("cdn-{i}.test"), target_addr.port()),
                format!("msg-{i}").into_bytes(),
            )
            .await
            .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let mut observed = HashMap::new();
    let mut ports = HashSet::new();
    let mut buf = [0u8; 64];
    for _ in 0..8 {
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let tag = String::from_utf8(buf[..n].to_vec()).unwrap();
        ports.insert(src.port());
        observed.insert(tag, src);
    }
    assert_eq!(ports.len(), 8, "all 8 colliding domains must get distinct ports");

    // Reply in reverse order 7..=0 and verify exact restoration for every single one.
    for i in (0..8).rev() {
        let src = observed[&format!("msg-{i}")];
        target
            .send_to(format!("reply-{i}").as_bytes(), src)
            .await
            .unwrap();
        let rep = recv_reply_timeout(&mut rx, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(rep.source, domain_dest(&format!("cdn-{i}.test"), target_addr.port()));
        assert_eq!(rep.payload, format!("reply-{i}").as_bytes());
    }

    pool.close().await;
    assert_eq!(pool.active_direct_sockets(), 0);
    assert_eq!(pool.active_reader_tasks(), 0);
    assert_eq!(pool.active_proxy_tasks(), 0);
    assert_eq!(budgets.inbound_udp_session_occupied("in-test"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_disable_domain_unmapping_preserves_peer_ip_on_direct_and_proxy_replies() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();

    dispatcher.set_host("no-unmap.test", target_addr.ip());
    dispatcher.set_override(
        "no-unmap.test",
        RouteOverrideRule {
            outbound_index: 0,
            udp_disable_domain_unmapping: true,
            ..Default::default()
        },
    );
    dispatcher.set_override(
        "proxy-no-unmap.test",
        RouteOverrideRule {
            outbound_index: 1,
            override_dest: Some(ip_dest(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 443)),
            proxy_multi_target: true,
            udp_disable_domain_unmapping: true,
            ..Default::default()
        },
    );

    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));

    // 1. Direct outbound: dials resolved domain IP, reply preserves real IP instead of unmapping to domain.
    pool.send_to(
        domain_dest("no-unmap.test", target_addr.port()),
        b"ping-direct".to_vec(),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 64];
    let (n, src) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping-direct");
    target.send_to(b"pong-direct", src).await.unwrap();
    let rep_direct = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        rep_direct.source,
        ip_dest(target_addr.ip(), target_addr.port()),
        "udpDisableDomainUnmapping=true must keep real peer IP on direct UDP reply"
    );
    assert_eq!(rep_direct.payload, b"pong-direct");

    // 2. Proxy multi-target outbound: upstream replies with IP; must NOT unmap back to client domain.
    pool.send_to(
        domain_dest("proxy-no-unmap.test", 443),
        b"ping-proxy".to_vec(),
    )
    .await
    .unwrap();
    let rep_proxy = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        rep_proxy.source,
        ip_dest(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 443),
        "udpDisableDomainUnmapping=true must keep upstream IP on proxy UDP reply"
    );
    assert_eq!(rep_proxy.payload, b"ping-proxy");

    pool.close().await;
}

#[test]
fn udp_idle_precision_and_unlimited_sentinel() {
    use super::{bucket_idle_ns, duration_ns};

    assert_eq!(bucket_idle_ns(None), 0);
    assert_eq!(bucket_idle_ns(Some(Duration::ZERO)), 1_000_000);
    assert_eq!(bucket_idle_ns(Some(Duration::from_nanos(1))), 1);
    assert_eq!(bucket_idle_ns(Some(Duration::from_nanos(1_999_999))), 1_999_999);
    assert_eq!(duration_ns(Duration::ZERO), 0);
    assert_eq!(duration_ns(Duration::MAX), u64::MAX);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_dropped_udp_upload_preserves_session_and_bucket_idle_timestamps() {
    use crate::connection_policy::PolicyRateLimiter;
    use weneed_config_adapter::NativeRateLimitPlan;

    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let cancel = CancellationToken::new();
    let limiter = Arc::new(PolicyRateLimiter::new(NativeRateLimitPlan {
        upload_bytes_per_sec: 64,
        download_bytes_per_sec: 0,
        upload_burst_bytes: 64,
        download_burst_bytes: 0,
    }));
    let config = AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        cancel,
    )
    .with_rate_limiter(Some(limiter))
    .with_udp_idle_policy(Some(Duration::from_secs(10)), None);
    let (pool, mut rx) = AdaptiveUdpNatPool::new(config);

    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();

    let first = pool
        .send_to(ip_dest(target_addr.ip(), target_addr.port()), b"ok".to_vec())
        .await
        .unwrap();
    assert!(!first.dropped && !first.blocked);

    let mut buf = [0u8; 64];
    let (n, src) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ok");
    target.send_to(b"reply", src).await.unwrap();
    let rep = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("expected initial reply");
    assert_eq!(rep.payload, b"reply");

    let session_ts_before = pool.last_active_ns.load(Ordering::Acquire);
    assert!(session_ts_before > 0);
    let bucket_handles: Vec<Arc<AtomicU64>> = {
        let guard = pool.session_idle.lock().unwrap();
        guard
            .bucket_idles
            .values()
            .map(|timer| Arc::clone(&timer.clock))
            .collect()
    };
    assert_eq!(bucket_handles.len(), 1);
    let bucket_ts_before = bucket_handles[0].load(Ordering::Acquire);
    assert!(bucket_ts_before > 0);

    tokio::time::sleep(Duration::from_millis(5)).await;

    let dropped_outcome = pool
        .send_to(
            ip_dest(target_addr.ip(), target_addr.port()),
            vec![0xCD; 200],
        )
        .await
        .unwrap();
    assert!(dropped_outcome.dropped, "oversized packet must be rate-dropped");
    assert!(dropped_outcome.blocked);
    assert_eq!(
        pool.last_active_ns.load(Ordering::Acquire),
        session_ts_before,
        "rate-dropped upload must not refresh session last_active_ns"
    );
    assert_eq!(
        bucket_handles[0].load(Ordering::Acquire),
        bucket_ts_before,
        "rate-dropped upload must not refresh bucket last_active_ns"
    );

    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_send_dual_target_first_packets_deliver_via_shared_proxy_and_direct_buckets() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let dispatcher_obs = Arc::clone(&dispatcher);
    dispatcher.set_override(
        "proxy-a.test",
        RouteOverrideRule {
            outbound_index: 1,
            proxy_multi_target: true,
            ..Default::default()
        },
    );
    dispatcher.set_override(
        "proxy-b.test",
        RouteOverrideRule {
            outbound_index: 1,
            proxy_multi_target: true,
            ..Default::default()
        },
    );
    let cancel = CancellationToken::new();
    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        cancel,
    ));

    // 1. Direct EIM bucket: single send to A, then single send to B with zero retries.
    let target_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = target_a.local_addr().unwrap();
    let addr_b = target_b.local_addr().unwrap();

    pool.send_to(ip_dest(addr_a.ip(), addr_a.port()), b"first-a".to_vec())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (na, src_a) = tokio::time::timeout(Duration::from_secs(2), target_a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..na], b"first-a");
    target_a.send_to(b"ack-a", src_a).await.unwrap();
    let rep_a = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("single-send direct target A reply");
    assert_eq!(rep_a.source, ip_dest(addr_a.ip(), addr_a.port()));
    assert_eq!(rep_a.payload, b"ack-a");

    pool.send_to(ip_dest(addr_b.ip(), addr_b.port()), b"first-b".to_vec())
        .await
        .unwrap();
    let (nb, src_b) = tokio::time::timeout(Duration::from_secs(2), target_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..nb], b"first-b");
    assert_eq!(src_a.port(), src_b.port(), "direct EIM targets must share egress port");
    target_b.send_to(b"ack-b", src_b).await.unwrap();
    let rep_b = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("single-send direct target B reply");
    assert_eq!(rep_b.source, ip_dest(addr_b.ip(), addr_b.port()));
    assert_eq!(rep_b.payload, b"ack-b");

    // 2. Shared multi-target ProxyBucket (UoT v2 model): single send to A, then single send to B.
    let primary_proxy_destination = domain_dest("proxy-a.test", 5301);
    let secondary_proxy_destination = domain_dest("proxy-b.test", 5302);
    pool.send_to(primary_proxy_destination.clone(), b"proxy-first-a".to_vec())
        .await
        .unwrap();
    let primary_proxy_reply = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("single-send proxy target A reply");
    assert_eq!(primary_proxy_reply.source, primary_proxy_destination);
    assert_eq!(primary_proxy_reply.payload, b"proxy-first-a");

    pool.send_to(secondary_proxy_destination.clone(), b"proxy-first-b".to_vec())
        .await
        .unwrap();
    let secondary_proxy_reply = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("single-send proxy target B reply");
    assert_eq!(secondary_proxy_reply.source, secondary_proxy_destination);
    assert_eq!(secondary_proxy_reply.payload, b"proxy-first-b");
    assert_eq!(
        pool.active_proxy_tasks(),
        1,
        "dual proxy targets must share a single active proxy NAT association"
    );
    assert_eq!(
        *dispatcher_obs.proxy_open_modes.lock().unwrap(),
        vec![true],
        "dispatcher must open exactly one multi-target proxy association for both targets"
    );

    pool.close().await;
}

struct TestPreopenedPlanner {
    outbound_index: usize,
    override_port: Option<u16>,
    plan_calls: AtomicU64,
}

impl PreopenedUdpRoutePlanner for TestPreopenedPlanner {
    fn plan_preopened_packet(
        &self,
        logical: &Destination,
        base_mapping: NativeTunUdpNatPolicy,
        base_filtering: NativeTunUdpNatPolicy,
    ) -> Result<ServerUdpRoutePlan, UdpDispatchError> {
        self.plan_calls.fetch_add(1, Ordering::AcqRel);
        let effective_target = match self.override_port {
            Some(port) => Destination::new(Network::Udp, logical.host().clone(), port),
            None => logical.clone(),
        };
        Ok(ServerUdpRoutePlan {
            bucket: UdpRouteBucket {
                outbound_index: self.outbound_index,
                mapping: base_mapping,
                filtering: base_filtering,
            },
            effective_target,
            outbound_kind: ServerUdpOutboundKind::Proxy {
                group_cancel: None,
                supports_multi_target: true,
                assoc_mode: UdpAssociationMode::Auto,
            },
            resolver_scope: None,
            udp_timeout_secs_override: None,
            udp_disable_domain_unmapping: false,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effective_destination_billing_deduplicates_override_port_and_blocks_excess_targets() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let shared_effective = domain_dest("effective-shared.test", 5353);
    let distinct_effective = domain_dest("effective-other.test", 5354);
    dispatcher.set_override(
        "raw-one.test",
        RouteOverrideRule {
            outbound_index: 1,
            override_dest: Some(shared_effective.clone()),
            proxy_multi_target: true,
            ..Default::default()
        },
    );
    dispatcher.set_override(
        "raw-two.test",
        RouteOverrideRule {
            outbound_index: 1,
            override_dest: Some(shared_effective),
            proxy_multi_target: true,
            ..Default::default()
        },
    );
    dispatcher.set_override(
        "raw-three.test",
        RouteOverrideRule {
            outbound_index: 1,
            override_dest: Some(distinct_effective),
            proxy_multi_target: true,
            ..Default::default()
        },
    );

    let limits = weneed_config_adapter::GeneralLimits {
        max_udp_destinations_per_session: 1,
        ..Default::default()
    };
    let budgets = CoreResourceBudgets::from_limits(limits);
    let (pool, mut rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
        Some(Arc::clone(&budgets)),
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));

    let dest_one = domain_dest("raw-one.test", 5001);
    let dest_two = domain_dest("raw-two.test", 5002);
    let dest_three = domain_dest("raw-three.test", 5003);

    let out1 = pool
        .send_to(dest_one.clone(), b"pkt-1".to_vec())
        .await
        .expect("send raw-one");
    assert!(!out1.blocked);
    let rep1 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("reply raw-one");
    assert_eq!(rep1.source, dest_one);
    assert_eq!(rep1.payload, b"pkt-1");

    let out2 = pool
        .send_to(dest_two.clone(), b"pkt-2".to_vec())
        .await
        .expect("send raw-two rewritten to same effective target");
    assert!(
        !out2.blocked,
        "two raw destinations rewritten to one effective target must consume only 1 destination slot"
    );
    let rep2 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("reply raw-two");
    assert_eq!(rep2.source, dest_two);
    assert_eq!(rep2.payload, b"pkt-2");

    let out3 = pool
        .send_to(dest_three, b"pkt-3".to_vec())
        .await
        .expect("send raw-three to distinct effective target");
    assert!(
        out3.blocked,
        "second distinct effective destination must be blocked when maxUdpDestinationsPerSession = 1"
    );
    assert_eq!(pool.stats_snapshot().filtered_drops, 1);

    let out1_again = pool
        .send_to(dest_one.clone(), b"pkt-1b".to_vec())
        .await
        .expect("re-send raw-one after blocked excess target");
    assert!(!out1_again.blocked);
    let rep1_again = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("reply raw-one after blocked target");
    assert_eq!(rep1_again.source, dest_one);
    assert_eq!(rep1_again.payload, b"pkt-1b");

    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preopened_seed_claims_once_isolates_apdm_and_closes_when_unclaimed() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let seed_closes = Arc::new(AtomicU64::new(0));
    let (seed_tx, seed_rx) = mpsc::channel(32);
    let planner = Arc::new(TestPreopenedPlanner {
        outbound_index: 3,
        override_port: None,
        plan_calls: AtomicU64::new(0),
    });
    let preopened = PreopenedMultiTargetUdp {
        outbound_index: 3,
        reader: Box::new(ChannelMultiReader(seed_rx)),
        writer: Box::new(EchoMultiWriter {
            replies: Some(seed_tx),
            closes: Arc::clone(&seed_closes),
        }),
        stream: None,
        session_permit: None,
        route_cancel: None,
        route_planner: Arc::clone(&planner) as Arc<dyn PreopenedUdpRoutePlanner>,
    };
    let limits = weneed_config_adapter::GeneralLimits {
        max_udp_destinations_per_session: 2,
        ..Default::default()
    };
    let budgets = CoreResourceBudgets::from_limits(limits);
    let nat_plan = NativeTunUdpNatPlan {
        mapping: NativeTunUdpNatPolicy::AddressAndPortDependent,
        filtering: NativeTunUdpNatPolicy::EndpointIndependent,
        max_sessions: None,
    };
    let (pool, mut rx) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
            Some(budgets),
            None,
            None,
            None,
            InboundPrincipal::default(),
            nat_plan,
            CancellationToken::new(),
        )
        .with_preopened(Some(preopened)),
    );

    let target_a = ip_dest(IpAddr::V4(Ipv4Addr::LOCALHOST), 9101);
    let target_b = ip_dest(IpAddr::V4(Ipv4Addr::LOCALHOST), 9102);
    let target_c = ip_dest(IpAddr::V4(Ipv4Addr::LOCALHOST), 9103);

    let out_a = pool
        .send_to(target_a.clone(), b"seed-a1".to_vec())
        .await
        .expect("send target A via preopened seed");
    assert!(!out_a.blocked);
    let rep_a = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("reply target A");
    assert_eq!(rep_a.source, target_a);
    assert_eq!(rep_a.payload, b"seed-a1");
    assert!(
        dispatcher.proxy_open_modes.lock().unwrap().is_empty(),
        "first APDM target must claim preopened seed without calling open_server_proxy_udp_association"
    );

    let out_b = pool
        .send_to(target_b.clone(), b"fresh-b1".to_vec())
        .await
        .expect("send target B via second APDM association");
    assert!(!out_b.blocked);
    let rep_b = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("reply target B");
    assert_eq!(rep_b.source, target_b);
    assert_eq!(rep_b.payload, b"fresh-b1");
    assert_eq!(
        *dispatcher.proxy_open_modes.lock().unwrap(),
        vec![false],
        "second APDM target must open a dedicated per-target association"
    );

    let out_c = pool
        .send_to(target_c, b"blocked-c".to_vec())
        .await
        .expect("send target C beyond maxUdpDestinationsPerSession = 2");
    assert!(out_c.blocked);
    assert_eq!(dispatcher.proxy_open_modes.lock().unwrap().len(), 1);

    let out_a2 = pool
        .send_to(target_a.clone(), b"seed-a2".to_vec())
        .await
        .expect("re-send target A on original preopened APDM association");
    assert!(!out_a2.blocked);
    let rep_a2 = recv_reply_timeout(&mut rx, Duration::from_secs(2))
        .await
        .expect("second reply target A");
    assert_eq!(rep_a2.source, target_a);
    assert_eq!(rep_a2.payload, b"seed-a2");
    assert_eq!(planner.plan_calls.load(Ordering::Acquire), 4);

    pool.close().await;
    assert_eq!(seed_closes.load(Ordering::Acquire), 1);
    assert_eq!(dispatcher.proxy_closes.load(Ordering::Acquire), 1);

    // Zero-packet flow close must also close an unclaimed preopened writer cleanly.
    let unclaimed_closes = Arc::new(AtomicU64::new(0));
    let (u_tx, u_rx) = mpsc::channel(4);
    let unclaimed = PreopenedMultiTargetUdp {
        outbound_index: 3,
        reader: Box::new(ChannelMultiReader(u_rx)),
        writer: Box::new(EchoMultiWriter {
            replies: Some(u_tx),
            closes: Arc::clone(&unclaimed_closes),
        }),
        stream: None,
        session_permit: None,
        route_cancel: None,
        route_planner: planner,
    };
    let (idle_pool, _idle_rx) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            dispatcher as Arc<dyn UdpDispatcher>,
            None,
            None,
            None,
            None,
            InboundPrincipal::default(),
            NativeTunUdpNatPlan::default(),
            CancellationToken::new(),
        )
        .with_preopened(Some(unclaimed)),
    );
    idle_pool.close().await;
    assert_eq!(
        unclaimed_closes.load(Ordering::Acquire),
        1,
        "closing a pool with zero UDP packets sent must close the unclaimed preopened writer"
    );
}

struct CancellableTestPreopenedPlanner {
    outbound_index: usize,
    force_cancelled: std::sync::atomic::AtomicBool,
}

impl PreopenedUdpRoutePlanner for CancellableTestPreopenedPlanner {
    fn plan_preopened_packet(
        &self,
        logical: &Destination,
        base_mapping: NativeTunUdpNatPolicy,
        base_filtering: NativeTunUdpNatPolicy,
    ) -> Result<ServerUdpRoutePlan, UdpDispatchError> {
        if self.force_cancelled.load(Ordering::Acquire) {
            return Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled));
        }
        Ok(ServerUdpRoutePlan {
            bucket: UdpRouteBucket {
                outbound_index: self.outbound_index,
                mapping: base_mapping,
                filtering: base_filtering,
            },
            effective_target: logical.clone(),
            outbound_kind: ServerUdpOutboundKind::Proxy {
                group_cancel: None,
                supports_multi_target: true,
                assoc_mode: UdpAssociationMode::Auto,
            },
            resolver_scope: None,
            udp_timeout_secs_override: None,
            udp_disable_domain_unmapping: false,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preopened_route_cancellation_signals_pool_while_standard_pool_switches_outbound_on_epoch_advance() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let limits = weneed_config_adapter::GeneralLimits {
        max_udp_sessions: 1,
        ..Default::default()
    };
    let budgets = CoreResourceBudgets::from_limits(limits);
    let single_slot_nat = NativeTunUdpNatPlan {
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::EndpointIndependent,
        max_sessions: Some(1),
    };

    // 1. Claimed preopened session cancelled via route_cancel releases single-slot permits on close.
    let permit_claimed =
        reserve_inbound_udp_nat_session(Some(&budgets), "in-selector", single_slot_nat)
            .expect("reserve claimed session permit");
    assert!(
        reserve_inbound_udp_nat_session(Some(&budgets), "in-selector", single_slot_nat).is_err(),
        "second session must be blocked while single-slot permit is held"
    );
    let claimed_closes = Arc::new(AtomicU64::new(0));
    let (c_tx, c_rx) = mpsc::channel(16);
    let route_cancel_claimed = CancellationToken::new();
    let planner_claimed = Arc::new(CancellableTestPreopenedPlanner {
        outbound_index: 4,
        force_cancelled: std::sync::atomic::AtomicBool::new(false),
    });
    let (claimed_pool, mut claimed_replies) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
            Some(Arc::clone(&budgets)),
            None,
            None,
            None,
            InboundPrincipal::default(),
            single_slot_nat,
            CancellationToken::new(),
        )
        .with_session_permit(permit_claimed)
        .with_preopened(Some(PreopenedMultiTargetUdp {
            outbound_index: 4,
            reader: Box::new(ChannelMultiReader(c_rx)),
            writer: Box::new(EchoMultiWriter {
                replies: Some(c_tx),
                closes: Arc::clone(&claimed_closes),
            }),
            stream: None,
            session_permit: None,
            route_cancel: Some(PreopenedRouteCancel::new(route_cancel_claimed.clone())),
            route_planner: planner_claimed,
        })),
    );
    assert!(!claimed_pool.is_cancelled());
    let dest_a = ip_dest(IpAddr::V4(Ipv4Addr::LOCALHOST), 9201);
    let out = claimed_pool
        .send_to(dest_a.clone(), b"before-switch".to_vec())
        .await
        .expect("send before route_cancel");
    assert!(!out.blocked);
    let rep = recv_reply_timeout(&mut claimed_replies, Duration::from_secs(2))
        .await
        .expect("reply before route_cancel");
    assert_eq!(rep.payload, b"before-switch");

    route_cancel_claimed.cancel();
    route_cancel_claimed.cancel();
    tokio::time::timeout(Duration::from_secs(2), claimed_pool.cancelled())
        .await
        .expect("claimed pool must observe route_cancel promptly");
    assert!(claimed_pool.is_cancelled());
    assert!(matches!(
        claimed_pool.send_to(dest_a.clone(), b"after-switch".to_vec()).await,
        Err(UdpDispatchError::Platform(crate::PlatformNetworkError::Cancelled))
    ));
    claimed_pool.close().await;
    assert_eq!(claimed_closes.load(Ordering::Acquire), 1);
    assert_eq!(budgets.inbound_udp_session_occupied("in-selector"), 0);

    // 2. Unclaimed preopened session (0 datagrams sent) cancelled via route_cancel closes seed and frees permit.
    let permit_unclaimed =
        reserve_inbound_udp_nat_session(Some(&budgets), "in-selector", single_slot_nat)
            .expect("reserve unclaimed session permit after claimed close");
    let unclaimed_closes = Arc::new(AtomicU64::new(0));
    let (u_tx, u_rx) = mpsc::channel(16);
    let route_cancel_unclaimed = CancellationToken::new();
    let planner_unclaimed = Arc::new(CancellableTestPreopenedPlanner {
        outbound_index: 4,
        force_cancelled: std::sync::atomic::AtomicBool::new(false),
    });
    let (unclaimed_pool, _unclaimed_replies) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
            Some(Arc::clone(&budgets)),
            None,
            None,
            None,
            InboundPrincipal::default(),
            single_slot_nat,
            CancellationToken::new(),
        )
        .with_session_permit(permit_unclaimed)
        .with_preopened(Some(PreopenedMultiTargetUdp {
            outbound_index: 4,
            reader: Box::new(ChannelMultiReader(u_rx)),
            writer: Box::new(EchoMultiWriter {
                replies: Some(u_tx),
                closes: Arc::clone(&unclaimed_closes),
            }),
            stream: None,
            session_permit: None,
            route_cancel: Some(PreopenedRouteCancel::new(route_cancel_unclaimed.clone())),
            route_planner: planner_unclaimed,
        })),
    );
    route_cancel_unclaimed.cancel();
    tokio::time::timeout(Duration::from_secs(2), unclaimed_pool.cancelled())
        .await
        .expect("unclaimed pool must observe route_cancel promptly");
    assert!(unclaimed_pool.is_cancelled());
    unclaimed_pool.close().await;
    assert_eq!(unclaimed_closes.load(Ordering::Acquire), 1);
    assert_eq!(budgets.inbound_udp_session_occupied("in-selector"), 0);

    // 3. Synchronous TcpDispatchError::Cancelled from route_planner marks pool cancelled immediately.
    let sync_closes = Arc::new(AtomicU64::new(0));
    let (s_tx, s_rx) = mpsc::channel(4);
    let sync_planner = Arc::new(CancellableTestPreopenedPlanner {
        outbound_index: 4,
        force_cancelled: std::sync::atomic::AtomicBool::new(true),
    });
    let (sync_pool, _sync_replies) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
            None,
            None,
            None,
            None,
            InboundPrincipal::default(),
            NativeTunUdpNatPlan::default(),
            CancellationToken::new(),
        )
        .with_preopened(Some(PreopenedMultiTargetUdp {
            outbound_index: 4,
            reader: Box::new(ChannelMultiReader(s_rx)),
            writer: Box::new(EchoMultiWriter {
                replies: Some(s_tx),
                closes: Arc::clone(&sync_closes),
            }),
            stream: None,
            session_permit: None,
            route_cancel: None,
            route_planner: sync_planner,
        })),
    );
    assert!(matches!(
        sync_pool.send_to(dest_a, b"race-pkt".to_vec()).await,
        Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled))
    ));
    assert!(sync_pool.is_cancelled());
    sync_pool.close().await;
    assert_eq!(sync_closes.load(Ordering::Acquire), 1);

    // 4. Non-preopened standard AdaptiveUdpNatPool stays alive and switches outbound on epoch advance.
    let target_alpha = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind alpha UDP echo socket");
    let target_beta = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind beta UDP echo socket");
    let alpha_addr = target_alpha.local_addr().expect("alpha local_addr");
    let beta_addr = target_beta.local_addr().expect("beta local_addr");
    dispatcher.set_override(
        "dynamic-switch.test",
        RouteOverrideRule {
            outbound_index: 1,
            override_dest: Some(ip_dest(alpha_addr.ip(), alpha_addr.port())),
            ..Default::default()
        },
    );
    let (std_pool, mut std_rx) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));
    let logical_dest = domain_dest("dynamic-switch.test", 5300);
    let out_alpha = std_pool
        .send_to(logical_dest.clone(), b"via-alpha".to_vec())
        .await
        .expect("send via alpha");
    assert_eq!(out_alpha.outbound_index, 1);
    let mut buf = [0u8; 64];
    let (na, peer_a) =
        tokio::time::timeout(Duration::from_secs(2), target_alpha.recv_from(&mut buf))
            .await
            .expect("timeout waiting for alpha packet")
            .expect("recv from alpha");
    assert_eq!(&buf[..na], b"via-alpha");
    target_alpha
        .send_to(b"ack-alpha", peer_a)
        .await
        .expect("send alpha reply");
    let rep_alpha = recv_reply_timeout(&mut std_rx, Duration::from_secs(2))
        .await
        .expect("reply from alpha");
    assert_eq!(rep_alpha.payload, b"ack-alpha");

    dispatcher.set_override(
        "dynamic-switch.test",
        RouteOverrideRule {
            outbound_index: 2,
            override_dest: Some(ip_dest(beta_addr.ip(), beta_addr.port())),
            ..Default::default()
        },
    );
    dispatcher.bump_epoch();
    assert!(
        !std_pool.is_cancelled(),
        "standard non-preopened pool must stay alive across outbound group epoch advance"
    );
    let out_beta = std_pool
        .send_to(logical_dest, b"via-beta".to_vec())
        .await
        .expect("send via beta after epoch advance");
    assert_eq!(out_beta.outbound_index, 2);
    let (nb, peer_b) =
        tokio::time::timeout(Duration::from_secs(2), target_beta.recv_from(&mut buf))
            .await
            .expect("timeout waiting for beta packet")
            .expect("recv from beta");
    assert_eq!(&buf[..nb], b"via-beta");
    target_beta
        .send_to(b"ack-beta", peer_b)
        .await
        .expect("send beta reply");
    let rep_beta = recv_reply_timeout(&mut std_rx, Duration::from_secs(2))
        .await
        .expect("reply from beta");
    assert_eq!(rep_beta.payload, b"ack-beta");

    std_pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preopened_route_cancel_exits_bridge_on_normal_close_early_drop_and_saturated_tracker_avoids_cache_pollution() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();

    // 1. Normal pool.close() must cancel preopened_route_cancel so its bridge task exits promptly
    //    even while both parent session and group cancellation remain uncancelled.
    let parent_cancel = CancellationToken::new();
    let group_cancel = CancellationToken::new();
    let bridge_token = CancellationToken::new();
    let bridge_task = {
        let g = group_cancel.clone();
        let c = bridge_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = g.cancelled() => c.cancel(),
                () = c.cancelled() => {}
            }
        })
    };
    let (tx1, rx1) = mpsc::channel(4);
    let (pool, _replies) = AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
            None,
            None,
            None,
            None,
            InboundPrincipal::default(),
            NativeTunUdpNatPlan::default(),
            parent_cancel.clone(),
        )
        .with_preopened(Some(PreopenedMultiTargetUdp {
            outbound_index: 4,
            reader: Box::new(ChannelMultiReader(rx1)),
            writer: Box::new(EchoMultiWriter {
                replies: Some(tx1),
                closes: Arc::new(AtomicU64::new(0)),
            }),
            stream: None,
            session_permit: None,
            route_cancel: Some(PreopenedRouteCancel::new(bridge_token)),
            route_planner: Arc::new(CancellableTestPreopenedPlanner {
                outbound_index: 4,
                force_cancelled: std::sync::atomic::AtomicBool::new(false),
            }),
        })),
    );
    pool.close().await;
    tokio::time::timeout(Duration::from_secs(2), bridge_task)
        .await
        .expect("bridge task must exit on normal pool.close()")
        .expect("bridge task join");
    assert!(!parent_cancel.is_cancelled());
    assert!(!group_cancel.is_cancelled());

    // 2. Dropping PreopenedMultiTargetUdp before AdaptiveUdpNatPool::new must also cancel route_cancel.
    let early_token = CancellationToken::new();
    let early_bridge = {
        let g = group_cancel.clone();
        let c = early_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = g.cancelled() => c.cancel(),
                () = c.cancelled() => {}
            }
        })
    };
    let (tx2, rx2) = mpsc::channel(4);
    let pre = PreopenedMultiTargetUdp {
        outbound_index: 4,
        reader: Box::new(ChannelMultiReader(rx2)),
        writer: Box::new(EchoMultiWriter {
            replies: Some(tx2),
            closes: Arc::new(AtomicU64::new(0)),
        }),
        stream: None,
        session_permit: None,
        route_cancel: Some(PreopenedRouteCancel::new(early_token)),
        route_planner: Arc::new(CancellableTestPreopenedPlanner {
            outbound_index: 4,
            force_cancelled: std::sync::atomic::AtomicBool::new(false),
        }),
    };
    drop(pre);
    tokio::time::timeout(Duration::from_secs(2), early_bridge)
        .await
        .expect("bridge task must exit on early PreopenedMultiTargetUdp drop")
        .expect("early bridge join");

    // 3. Non-preopened pool with saturated maxUdpDestinationsPerSession must not pollute route_cache.
    let target_a = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind target_a");
    let addr_a = target_a.local_addr().expect("addr_a");
    let target_b = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind target_b");
    let addr_b = target_b.local_addr().expect("addr_b");
    let cap_one_limits = weneed_config_adapter::GeneralLimits {
        max_udp_destinations_per_session: 1,
        ..Default::default()
    };
    let cap_one_budgets = CoreResourceBudgets::from_limits(cap_one_limits);
    let (std_pool, _std_replies) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::clone(&dispatcher) as Arc<dyn UdpDispatcher>,
        Some(cap_one_budgets),
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    ));
    let out1 = std_pool
        .send_to(ip_dest(addr_a.ip(), addr_a.port()), b"first".to_vec())
        .await
        .expect("first dest allowed");
    assert!(!out1.blocked);
    let out2 = std_pool
        .send_to(ip_dest(addr_b.ip(), addr_b.port()), b"second".to_vec())
        .await
        .expect("second dest filtered");
    assert!(out2.blocked);
    let cache_len = std_pool
        .route_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entries
        .len();
    assert_eq!(
        cache_len, 1,
        "rejected destination beyond maxUdpDestinationsPerSession must not be inserted into route_cache"
    );
    std_pool.close().await;
}

mod direct_limits;
mod direct_writes;
mod preflight_refund;
mod provisional_owner;

#[cfg(feature = "udp-relay")]
#[path = "bind_withdrawal.rs"]
mod bind_withdrawal;
