// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Controlled concurrency tests for Nowhere (`NW3`) QUIC `maxOpenStreams`
//! pre-reservation (concurrent pre-`Ready` expansion, failure/cancellation slot
//! refund, multi-stream sharing) and explicit `CoreResourceBudgets.quic_memory`
//! single-slot enforcement without thread-local budget state.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::oneshot;
use weneed_config_adapter::{
    CoreConfigPlan, GeneralQuicLimits, NativeQuicGeneralPlan, OutboundProtocolPlan,
    parse_native_config_json,
};
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_quic_transport::runtime::SessionOwners;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, FirstAddress, Host, Network};

use super::super::{Portal, Vector};
use super::fixture::{
    EchoTcpDispatcher, GeneratedCert, LoopbackResolver, TEST_SHARED_KEY, generate_test_cert,
    make_host_policy, read_to_end_boxed, split_external_ready, udp_echo_dispatcher,
    write_all_boxed,
};
use super::quic_loopback::{bind_nonblocking_udp, snapshot_owners, spawn_quic_portal};
use crate::inbound::{InboundServices, InboundTable, PreparedInboundSlot};
use crate::native_socks_transport::{
    NativeDispatch, NativeFuture, NativeTcpDispatcher, TcpDispatchRequest,
};
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_native::{RawEndpointPrepareContext, RawEndpointRuntime};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailureKind as Kind,
};
use crate::{
    AllowAllSocketPolicy, LogRuntime, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkError, SocksConnectHost, TcpDispatchError,
};

struct PreReadyBarrier {
    entered_tx: Option<oneshot::Sender<()>>,
    release_rx: Option<oneshot::Receiver<()>>,
}

struct BarrierTcpDispatcher {
    barrier: Mutex<PreReadyBarrier>,
    echo: EchoTcpDispatcher,
}

impl BarrierTcpDispatcher {
    fn new() -> (
        Arc<Self>,
        oneshot::Receiver<()>,
        oneshot::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let dispatcher = Arc::new(Self {
            barrier: Mutex::new(PreReadyBarrier {
                entered_tx: Some(entered_tx),
                release_rx: Some(release_rx),
            }),
            echo: EchoTcpDispatcher,
        });
        (dispatcher, entered_rx, release_tx)
    }

    fn reset_barrier(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let mut guard = self
            .barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entered_tx = Some(entered_tx);
        guard.release_rx = Some(release_rx);
        (entered_rx, release_tx)
    }
}

impl NativeTcpDispatcher for BarrierTcpDispatcher {
    type Session = RawUploadReady;

    fn accepts_target(&self, _host: &SocksConnectHost) -> bool {
        true
    }

    fn dispatch_tcp<'a>(
        &'a self,
        request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        let host_label = match request.pending.host() {
            SocksConnectHost::Ip(ip) => ip.to_string(),
            SocksConnectHost::Domain(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        };
        if host_label == "reject.nowhere.test" {
            return Box::pin(async { Err(TcpDispatchError::Internal) });
        }
        let hold_gate = if host_label == "hold.nowhere.test" {
            let mut guard = self
                .barrier
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Some((guard.entered_tx.take(), guard.release_rx.take()))
        } else {
            None
        };
        Box::pin(async move {
            if let Some((entered_tx, release_rx)) = hold_gate {
                if let Some(tx) = entered_tx {
                    let _entered = tx.send(());
                }
                if let Some(rx) = release_rx {
                    tokio::select! {
                        biased;
                        () = request.cancel.cancelled() => return Err(TcpDispatchError::Cancelled),
                        _ = rx => {}
                    }
                }
            }
            self.echo.dispatch_tcp(request).await
        })
    }
}

fn quic_limits_config(
    port: u16,
    cert: &GeneratedCert,
    max_open_streams: u32,
    max_memory_bytes: Option<u64>,
) -> serde_json::Value {
    let mut general = serde_json::Map::new();
    general.insert("schema".to_owned(), json!({ "major": 1, "minor": 0 }));
    if let Some(mem) = max_memory_bytes {
        general.insert(
            "limits".to_owned(),
            json!({ "quic": { "maxMemoryBytes": mem } }),
        );
    }
    json!({
        "general": serde_json::Value::Object(general),
        "inbound": [{
            "tag": "nw-quic-in",
            "protocol": "nowhere",
            "listen": [{ "address": "127.0.0.1", "port": port, "networks": ["udp"] }],
            "settings": {
                "carriers": ["quic"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "nw-out",
            "protocol": "nowhere",
            "server": { "address": "127.0.0.1", "port": port },
            "settings": {
                "carrier": "quic",
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false },
                "quic": { "maxOpenStreams": max_open_streams }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "trust": { "pinnedCertSha256Only": [cert.sha256_hex] }
                }
            }
        }],
        "route": { "final": "nw-out" }
    })
}

fn build_gated_portal(
    config_json: &serde_json::Value,
    clock: &Arc<NtpClock>,
    dispatcher: Arc<BarrierTcpDispatcher>,
) -> (Arc<Portal>, Arc<InboundServices>, Arc<CoreConfigPlan>) {
    let parsed = Arc::new(
        parse_native_config_json(&config_json.to_string()).expect("parse QUIC limits config"),
    );
    let timeout = Duration::from_secs(5);
    let portal = Arc::new(
        Portal::prepare(
            &parsed.inbounds()[0],
            make_host_policy(timeout),
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
            clock,
        )
        .expect("prepare Portal"),
    );
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let budgets = CoreResourceBudgets::from_limits(parsed.limits());
    let (portal_registry, _) =
        crate::vless_reverse::PortalRegistry::from_config(&parsed, None).expect("portal registry");
    let table = InboundTable::prepare(
        Arc::clone(&parsed),
        vec![PreparedInboundSlot::Nowhere(Arc::clone(&portal))],
        Vec::new(),
        &budgets,
    )
    .expect("prepare InboundTable");
    let services = Arc::new(InboundServices {
        table,
        platform,
        resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
            LoopbackResolver,
        )),
        selector: Arc::new(FirstAddress),
        log_runtime: LogRuntime::new_prepared(parsed.log()),
        portal_registry: Arc::new(portal_registry),
        udp_dispatcher: Some(Arc::new(udp_echo_dispatcher())),
        tcp_dispatcher: dispatcher,
        registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
        stats: Arc::new(crate::stats_hooks::NoopStatsSink),
        outbound_tags: Arc::from(vec![Box::from("nw-out")]),
        establishment_timeout: timeout,
        max_streams_per_connection: 128,
        xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
        resource_budgets: budgets,
    });
    (portal, services, parsed)
}

fn prepare_vector_with_budgets(
    parsed: &CoreConfigPlan,
    clock: &Arc<NtpClock>,
    budgets: Option<Arc<CoreResourceBudgets>>,
) -> (Arc<Vector>, SessionOwners) {
    let outbound = &parsed.outbounds()[0];
    let OutboundProtocolPlan::Nowhere(plan) = outbound.protocol() else {
        panic!("expected Nowhere outbound plan");
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let counters = Arc::new(RawCounters::default());
    let mut ctx = RawEndpointPrepareContext::standalone(platform, counters)
        .with_resource_budgets(budgets);
    ctx.quic_general = parsed.quic();
    ctx.quic_limits = parsed.quic_limits();
    ctx.runtime = Some(RawEndpointRuntime::new(clock));
    let vector = Arc::new(Vector::prepare(outbound, plan, ctx).expect("prepare Vector"));
    let mut owners = SessionOwners::default();
    vector
        .register_pool(&mut owners)
        .expect("register Vector QUIC pool");
    (vector, owners)
}

async fn roundtrip_echo(vector: &Vector, host: &str, port: u16, body: &[u8]) {
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new(host).expect("valid domain")),
        port,
    );
    let cancel = CancellationToken::new();
    let ready = vector
        .connect(
            &target,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("Vector QUIC connect");
    let (mut reader, mut writer) = split_external_ready(ready);
    write_all_boxed(&mut writer, body)
        .await
        .expect("write payload");
    writer.0.finish_upload_boxed().await.expect("finish upload");
    let got = read_to_end_boxed(&mut reader).await.expect("read response");
    let mut expected = format!("{host}:{port}\n").into_bytes();
    expected.extend_from_slice(body);
    expected.extend_from_slice(b"|after-fin");
    assert_eq!(got, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_max_open_streams_one_expands_to_second_connection_on_concurrent_pre_ready_streams() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let cfg = quic_limits_config(bound.local_addr.port(), &cert, 1, None);
    let (dispatcher, entered_rx, release_tx) = BarrierTcpDispatcher::new();
    let (portal, services, parsed) = build_gated_portal(&cfg, &clock, dispatcher);
    let (accept_stop, stop, server_handle) = spawn_quic_portal(portal, vec![bound], services);
    let (vector, owners) = prepare_vector_with_budgets(&parsed, &clock, None);

    let vec_hold = Arc::clone(&vector);
    let hold_task = tokio::spawn(async move {
        roundtrip_echo(&vec_hold, "hold.nowhere.test", 443, b"held-stream").await;
    });

    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("Stream 1 reached Portal pre-Ready barrier")
        .expect("entered_tx");
    assert_eq!(snapshot_owners(&owners).connections_established, 1);

    // Stream 1 is still parked before `SetupResult::Ready`; under `maxOpenStreams = 1`,
    // Stream 2 must NOT share Connection 1 and must dial Connection 2.
    roundtrip_echo(&vector, "fast.nowhere.test", 8443, b"second-conn").await;
    assert_eq!(
        snapshot_owners(&owners).connections_established,
        2,
        "maxOpenStreams=1 must establish a 2nd QUIC connection when Stream 1 is pending pre-Ready"
    );

    release_tx.send(()).expect("release held stream");
    hold_task.await.expect("Stream 1 finished cleanly");

    owners.shutdown(Duration::from_secs(2)).await;
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join QUIC Portal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_max_open_streams_one_refunds_slot_on_setup_rejection_and_pre_ready_cancellation() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let cfg = quic_limits_config(bound.local_addr.port(), &cert, 1, None);
    let (dispatcher, entered_rx, release_tx) = BarrierTcpDispatcher::new();
    let (portal, services, parsed) =
        build_gated_portal(&cfg, &clock, Arc::clone(&dispatcher));
    let (accept_stop, stop, server_handle) = spawn_quic_portal(portal, vec![bound], services);
    let (vector, owners) = prepare_vector_with_budgets(&parsed, &clock, None);

    // 1. Pre-Ready SetupResult::DialFailed rejection must refund the slot on Connection 1.
    let reject_target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("reject.nowhere.test").expect("domain")),
        443,
    );
    let rej_res = vector
        .connect(
            &reject_target,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await;
    assert!(rej_res.is_err(), "SetupResult::DialFailed must fail connect");
    assert_eq!(snapshot_owners(&owners).connections_established, 1);

    // 2. Pre-Ready caller cancellation must reuse Connection 1 and refund its slot on cancel.
    let hold_target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("hold.nowhere.test").expect("domain")),
        443,
    );
    let cancel_token = CancellationToken::new();
    let cancel_for_call = cancel_token.clone();
    let vec_cancel = Arc::clone(&vector);
    let cancelled_task = tokio::spawn(async move {
        vec_cancel
            .connect(
                &hold_target,
                Instant::now() + Duration::from_secs(10),
                &cancel_for_call,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("cancelled candidate reached pre-Ready barrier on Connection 1")
        .expect("entered_tx");
    assert_eq!(
        snapshot_owners(&owners).connections_established,
        1,
        "Rejected stream must have refunded its slot so the next stream reused Connection 1"
    );

    cancel_token.cancel();
    let cancel_err = cancelled_task
        .await
        .expect("join cancelled connect")
        .err()
        .expect("cancelled connect must return Err");
    assert_eq!(cancel_err.kind, Kind::Cancelled);
    let _released = release_tx.send(());
    let _unused = dispatcher.reset_barrier();

    // 3. Subsequent request must still reuse Connection 1 (total connections == 1).
    roundtrip_echo(&vector, "fast.nowhere.test", 9443, b"reused-after-refund").await;
    assert_eq!(
        snapshot_owners(&owners).connections_established,
        1,
        "Pre-Ready cancellation must refund its slot so Connection 1 remains reusable"
    );

    owners.shutdown(Duration::from_secs(2)).await;
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join QUIC Portal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_max_open_streams_two_shares_single_connection_across_concurrent_pre_ready_streams() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let cfg = quic_limits_config(bound.local_addr.port(), &cert, 2, None);
    let (dispatcher, entered_rx, release_tx) = BarrierTcpDispatcher::new();
    let (portal, services, parsed) = build_gated_portal(&cfg, &clock, dispatcher);
    let (accept_stop, stop, server_handle) = spawn_quic_portal(portal, vec![bound], services);
    let (vector, owners) = prepare_vector_with_budgets(&parsed, &clock, None);

    let vec_hold = Arc::clone(&vector);
    let hold_task = tokio::spawn(async move {
        roundtrip_echo(&vec_hold, "hold.nowhere.test", 443, b"stream-one").await;
    });

    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("Stream 1 reached pre-Ready barrier")
        .expect("entered_tx");

    roundtrip_echo(&vector, "fast.nowhere.test", 8443, b"stream-two").await;
    release_tx.send(()).expect("release held stream");
    hold_task.await.expect("Stream 1 finished cleanly");

    assert_eq!(
        snapshot_owners(&owners).connections_established,
        1,
        "maxOpenStreams=2 must multiplex two concurrent streams on 1 QUIC connection"
    );

    owners.shutdown(Duration::from_secs(2)).await;
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join QUIC Portal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_explicit_resource_budgets_enforce_single_slot_memory_cap_without_thread_local_scope() {
    const SINGLE_SLOT_BYTES: u64 = 34_603_008;

    assert!(
        weneed_platform_net::connection_budget::current_resource_budgets().is_none(),
        "test must run without thread-local current_resource_budgets installed"
    );

    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound_a = bind_nonblocking_udp();
    let bound_b = bind_nonblocking_udp();
    let cfg_a = quic_limits_config(bound_a.local_addr.port(), &cert, 4, Some(SINGLE_SLOT_BYTES));
    let cfg_b = quic_limits_config(bound_b.local_addr.port(), &cert, 4, Some(SINGLE_SLOT_BYTES));

    let (disp_a, _, _) = BarrierTcpDispatcher::new();
    let (disp_b, _, _) = BarrierTcpDispatcher::new();
    let (portal_a, svc_a, parsed_a) = build_gated_portal(&cfg_a, &clock, disp_a);
    let (portal_b, svc_b, parsed_b) = build_gated_portal(&cfg_b, &clock, disp_b);
    let (acc_a, stop_a, handle_a) = spawn_quic_portal(portal_a, vec![bound_a], svc_a);
    let (acc_b, stop_b, handle_b) = spawn_quic_portal(portal_b, vec![bound_b], svc_b);

    let shared_budgets = CoreResourceBudgets::from_limits(parsed_a.limits());
    assert_eq!(shared_budgets.quic_memory.limit_bytes(), SINGLE_SLOT_BYTES);
    assert_eq!(shared_budgets.quic_memory.used_bytes(), 0);

    let (vec_a, owners_a) =
        prepare_vector_with_budgets(&parsed_a, &clock, Some(Arc::clone(&shared_budgets)));
    let (vec_b, owners_b) =
        prepare_vector_with_budgets(&parsed_b, &clock, Some(Arc::clone(&shared_budgets)));

    roundtrip_echo(&vec_a, "slot-a.nowhere.test", 443, b"occupy-slot").await;
    assert_eq!(
        shared_budgets.quic_memory.used_bytes(),
        SINGLE_SLOT_BYTES,
        "explicit CoreResourceBudgets.quic_memory must record 33 MiB reservation"
    );

    // While `vec_a`'s pooled connection holds the sole 33 MiB slot, `vec_b` must be denied.
    let target_b = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("slot-b.nowhere.test").expect("domain")),
        443,
    );
    let denied = vec_b
        .connect(
            &target_b,
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .err()
        .expect("2nd QUIC peer must be denied when single memory slot is occupied");
    assert_eq!(
        denied.kind,
        Kind::Platform(PlatformNetworkError::QuicMemoryLimit)
    );

    // Retiring `owners_a` releases the 33 MiB reservation so `vec_b` immediately succeeds.
    owners_a.shutdown(Duration::from_secs(2)).await;
    assert_eq!(shared_budgets.quic_memory.used_bytes(), 0);

    roundtrip_echo(&vec_b, "slot-b.nowhere.test", 443, b"admitted-after-release").await;
    assert_eq!(shared_budgets.quic_memory.used_bytes(), SINGLE_SLOT_BYTES);

    owners_b.shutdown(Duration::from_secs(2)).await;
    assert_eq!(shared_budgets.quic_memory.used_bytes(), 0);

    acc_a.cancel();
    stop_a.cancel();
    acc_b.cancel();
    stop_b.cancel();
    handle_a.await.expect("join Portal A");
    handle_b.await.expect("join Portal B");
}
