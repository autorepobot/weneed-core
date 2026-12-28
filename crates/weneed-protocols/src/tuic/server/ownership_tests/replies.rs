// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the real association task with in-memory dispatch and a local QUIC pair.

use super::*;
use crate::adaptive_udp_nat_pool::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply};
use crate::inbound::{InboundSecurity, InboundTable, PreparedInboundSlot};
use crate::native_socks_transport::{NativeFuture, NativeTcpDispatcher, TcpDispatchRequest};
use crate::socks_raw_async_session::RawUploadReady;
use crate::udp_hooks::{UdpDestinationOpenRequest, UdpDispatchError, UdpDispatcher, UdpOpen};
use weneed_config_adapter::ProxyProtocolKind;
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use weneed_routing_core::{Destination, Host, InboundPrincipal, Network};

struct NoDispatch;

impl NativeTcpDispatcher for NoDispatch {
    type Session = RawUploadReady;

    fn dispatch_tcp<'a>(
        &'a self,
        _request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, crate::TcpDispatchError>> {
        Box::pin(async { Err(crate::TcpDispatchError::RouteRejected) })
    }
}

impl UdpDispatcher for NoDispatch {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
}

fn context(local_addr: SocketAddr) -> Arc<TuicSessionContext> {
    let plan = serde_json::json!({
        "general": {"schema":{"major":1,"minor":0}},
        "inbound": [{"tag":"fixture","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound": [{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    let config = Arc::new(
        weneed_config_adapter::parse_native_config_json(&plan.to_string()).expect("local plan"),
    );
    let budgets = CoreResourceBudgets::from_limits(config.limits());
    let listener = budgets.new_inbound_listener_budget_for(Some("fixture"));
    let session = budgets
        .admit_outer_inbound(&listener, Some(local_addr.ip()))
        .expect("admit fixture");
    let table = InboundTable::prepare(
        Arc::clone(&config),
        vec![PreparedInboundSlot::Proxy {
            protocol: ProxyProtocolKind::Socks,
            security: InboundSecurity::None,
        }],
        Vec::new(),
        &budgets,
    )
    .expect("matching plan");
    let services = Arc::new(InboundServices {
        table,
        platform: crate::PlatformNetwork::default(),
        resolution_backend: crate::server_resolution::ServerResolutionBackend::configured(
            Arc::default(),
        ),
        selector: Arc::new(weneed_routing_core::FirstAddress),
        log_runtime: crate::LogRuntime::new_prepared(config.log()),
        portal_registry: Arc::default(),
        #[cfg(feature = "transport-nowhere")]
        nowhere_egress_registry: Arc::default(),
        udp_dispatcher: Some(Arc::new(NoDispatch)),
        tcp_dispatcher: Arc::new(NoDispatch),
        registry: Arc::default(),
        io_counters: Arc::default(),
        stats: Arc::new(crate::stats_hooks::NoopStatsSink),
        outbound_tags: Arc::from(vec![Box::from("direct")]),
        establishment_timeout: Duration::from_secs(30),
        max_streams_per_connection: 8,
        xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
        resource_budgets: budgets,
    });
    Arc::new(TuicSessionContext {
        inbound_tag: "fixture".into(),
        identity: Arc::new(InboundIdentity::new("fixture", InboundProtocol::Tuic)),
        udp_nat: weneed_config_adapter::NativeTunUdpNatPlan::default(),
        acl: None,
        client_admission: ClientCertificateAdmission::default(),
        local_addr,
        auth_user: TuicAuthenticatedUser {
            uuid: [1; 16],
            account_id: "fixture".into(),
            name: "local".into(),
            control: weneed_config_adapter::NativeAccountControl::default(),
            account_cancel: CancellationToken::new(),
        },
        admitted_policy: None,
        services,
        max_udp_payload_bytes: None,
        udp_idle_base: None,
        explicit_udp_idle: None,
        active_ops: Arc::default(),
        session_permit: Mutex::new(session),
    })
}

async fn exercise(pair: &Pair, mode: UdpReplyMode, early: bool, parent: bool) {
    let ctx = context(pair.sender.remote_address());
    let assoc_cancel = CancellationToken::new();
    let parent_cancel = CancellationToken::new();
    let trigger = if parent {
        parent_cancel.clone()
    } else {
        assoc_cancel.clone()
    };
    let (pool, _unused) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::new(NoDispatch),
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        ctx.udp_nat,
        assoc_cancel.clone(),
    ));
    let (tx, reply_rx) = mpsc::channel(1);
    let (_uploads, rx) = mpsc::channel(1);
    let source = Destination::new(Network::Udp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 5353);
    let packet_id_gen = Arc::new(AtomicU16::new(7));
    tx.try_send(AdaptiveUdpReply {
        source: source.clone(),
        payload: b"reply".to_vec(),
        outbound_index: 0,
    })
    .expect("one reply");
    let writer = ServerUniWriter::new(pair.sender.clone(), 1);
    let held = writer.sem.acquire().await.expect("occupy writer slot");
    let task = relay_server_udp_assoc(TuicUdpAssocRelayArgs {
        assoc_id: 3,
        rx,
        pool,
        reply_rx,
        conn: pair.sender.clone(),
        uni_writer: writer.clone(),
        reply_mode: Arc::new(Mutex::new(mode)),
        ctx,
        packet_id_gen: Arc::clone(&packet_id_gen),
        parent_cancel,
        assoc_cancel: assoc_cancel.clone(),
        _sub_policy: None,
    });
    tokio::pin!(task);
    if early {
        trigger.cancel();
        task.await;
        assert_eq!(packet_id_gen.load(Ordering::Relaxed), 7);
        assert!(assoc_cancel.is_cancelled());
        return;
    }
    std::future::poll_fn(|cx| {
        assert!(
            task.as_mut().poll(cx).is_pending(),
            "association still active"
        );
        Poll::Ready(())
    })
    .await;
    assert_eq!(tx.capacity(), 1, "reply dequeued before cancellation");
    assert_eq!(packet_id_gen.load(Ordering::Relaxed), 8);
    trigger.cancel();
    if mode == UdpReplyMode::QuicUniStream {
        std::future::poll_fn(|cx| {
            assert!(
                task.as_mut().poll(cx).is_pending(),
                "writer still owns the selected reply"
            );
            Poll::Ready(())
        })
        .await;
    }
    drop(held);
    task.await;
    assert!(assoc_cancel.is_cancelled());
    assert_eq!(writer.sem.available_permits(), 1);
    let bytes = match mode {
        UdpReplyMode::QuicUniStream => {
            let mut recv = pair.peer.accept_uni().await.expect("reply stream");
            recv.read_to_end(4096).await.expect("reply and FIN")
        }
        UdpReplyMode::NativeDatagram => pair
            .peer
            .read_datagram()
            .await
            .expect("reply datagram")
            .to_vec(),
    };
    let InboundDatagram::Packet(header, payload) = decode_datagram(&bytes).expect("decode reply")
    else {
        panic!("expected packet");
    };
    assert_eq!(
        (
            header.assoc_id,
            header.pkt_id,
            header.frag_total,
            header.frag_id
        ),
        (3, 7, 1, 0)
    );
    assert_eq!(
        header.addr,
        TuicAddress::from_destination(&source).expect("source")
    );
    assert_eq!(payload.as_ref(), b"reply");
}

#[tokio::test]
async fn cancellation_before_and_after_reply_selection_has_distinct_ownership() {
    timeout(Duration::from_secs(45), async {
        let pair = pair().await;
        for mode in [UdpReplyMode::NativeDatagram, UdpReplyMode::QuicUniStream] {
            for parent in [true, false] {
                exercise(&pair, mode, true, parent).await;
                exercise(&pair, mode, false, parent).await;
            }
        }
        pair.peer.close(0u32.into(), b"finished");
        pair.sender.closed().await;
    })
    .await
    .expect("bounded reply and retirement");
}
