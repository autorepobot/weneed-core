// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold a real carrier at the first TLS flight to exercise cancellation before publication.

use super::*;
use crate::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use weneed_config_adapter::parse_native_config_json;
use weneed_protocols::vless_raw_native::{RawEndpointPrepareContext, WsDomainResolutionMode};
use weneed_routing_core::FirstAddress;

const BOUND: Duration = Duration::from_secs(12);

mod idle;
mod registration;
#[cfg(feature = "udp-relay")]
mod reply_tail;
mod retirement;
mod sing_mux;
#[cfg(feature = "udp-relay")]
mod udp_commit;
#[cfg(feature = "udp-relay")]
mod udp_shutdown;

fn cool_entry(session: &Arc<MuxCoolClientSession>, total: u32) -> Arc<CarrierEntry> {
    Arc::new(CarrierEntry {
        backend: CarrierBackend::MuxCool(Arc::clone(session)),
        cancel: session.cancel.clone(),
        opened_total: AtomicU32::new(total),
        reserved_opening: AtomicUsize::new(0),
        activity: Notify::new(),
        reuse: crate::vless_raw_state::CarrierReuse::default(),
        returned: None,
        tls_guard: None,
    })
}

fn destination() -> RouteDest {
    use weneed_routing_core::{Host, Network};
    RouteDest::new(
        Network::Tcp,
        Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        443,
    )
}

async fn assert_pending<T>(future: impl Future<Output = T>) {
    tokio::select! {
        biased;
        _ = future => panic!("held resource must prevent completion"),
        () = std::future::ready(()) => {}
    }
}

async fn silent_carrier() -> (TcpListener, OutboundMuxPool) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind silent peer");
    let port = listener.local_addr().expect("local listener").port();
    let spec = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"out","protocol":"vless",
          "server":{"address":"127.0.0.1","port":port},
          "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
          "transport":{"type":"tcp"},
          "security":{"type":"tls","settings":{"serverName":"example.com"}}
        }],
        "route":{"final":"out"}
    });
    let config = parse_native_config_json(&spec.to_string()).expect("silent TLS carrier config");
    let raw = RawEndpoint::prepare(
        &config.outbounds()[0],
        RawEndpointPrepareContext {
            platform: PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
            ),
            download_platform: None,
            client: None,
            counters: Arc::new(crate::vless_raw_state::RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        },
    )
    .expect("prepare TLS carrier");
    let pool = OutboundMuxPool::new(
        NativeOutboundMultiplexPlan {
            enabled: true,
            protocol: NativeMultiplexProtocol::SMux,
            max_connections: 1,
            scale_up_streams: 4,
            max_streams_per_connection: 8,
            idle_timeout_secs: NativeOutboundMultiplexPlan::DEFAULT_IDLE_TIMEOUT_SECS,
            padding: false,
            only_tcp: true,
            brutal: None,
        },
        #[cfg(feature = "udp-relay")]
        None,
        raw,
    );
    (listener, pool)
}

async fn first_flight(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.expect("accept carrier");
    let mut first = [0];
    stream.read_exact(&mut first).await.expect("first TLS byte");
    assert_eq!(first, [0x16]);
    stream
}

async fn hold_dial<'a>(
    pool: &'a OutboundMuxPool,
    listener: &TcpListener,
    cancel: &'a CancellationToken,
) -> (
    TcpStream,
    std::pin::Pin<Box<impl Future<Output = Result<AcquiredCarrier, VlessRawFailure>> + 'a>>,
) {
    let mut dial =
        Box::pin(pool.acquire_carrier(Instant::now() + Duration::from_secs(90), cancel, None));
    let peer = tokio::select! {
        outcome = &mut dial => panic!("silent peer must not finish a dial: {:?}", outcome.err()),
        result = tokio::time::timeout(BOUND,first_flight(listener)) => result.expect("in-flight handshake"),
    };
    (peer, dial)
}

#[tokio::test]
async fn dropping_an_in_flight_dial_returns_the_only_connection_slot() {
    let (listener, pool) = silent_carrier().await;
    let cancel = CancellationToken::new();
    let (peer, dial) = hold_dial(&pool, &listener, &cancel).await;
    drop(dial);
    drop(peer);
    let (replacement, next) = hold_dial(&pool, &listener, &cancel).await;
    drop(next);
    drop(replacement);
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
}

#[tokio::test]
async fn shutdown_cancels_a_silent_dial_and_fences_late_registration() {
    let (listener, pool) = silent_carrier().await;
    let cancel = CancellationToken::new();
    let (peer, dial) = hold_dial(&pool, &listener, &cancel).await;
    let (clean, result) = tokio::time::timeout(BOUND, async {
        tokio::join!(pool.shutdown_bounded(Instant::now() + BOUND), dial)
    })
    .await
    .expect("shutdown must wake the in-flight carrier without a peer reply");
    assert!(clean);
    assert_eq!(result.err().expect("dial rejected").kind, Kind::Cancelled);
    assert!(
        !cancel.is_cancelled(),
        "pool shutdown leaked into the caller's token"
    );
    let rejected = pool
        .acquire_carrier(Instant::now() + BOUND, &cancel, None)
        .await;
    assert_eq!(rejected.err().expect("pool closed").kind, Kind::Cancelled);
    drop(peer);
}

fn connected_mux_cool() -> (
    Arc<MuxCoolClientSession>,
    CancellationToken,
    tokio::io::DuplexStream,
) {
    let (transport, peer) = tokio::io::duplex(128);
    let cancel = CancellationToken::new();
    let client = MuxCoolClientSession::start(
        transport,
        #[cfg(feature = "udp-relay")]
        None,
        cancel.clone(),
    );
    (Arc::new(client), cancel, peer)
}

#[tokio::test]
async fn a_ready_carrier_behind_the_shutdown_fence_is_retired_before_stop_returns() {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    let slot = pool.dials.reserve();
    let (session, token, mut peer) = connected_mux_cool();
    let entry = CarrierEntry {
        backend: CarrierBackend::MuxCool(Arc::clone(&session)),
        cancel: token.clone(),
        opened_total: AtomicU32::new(0),
        reserved_opening: AtomicUsize::new(0),
            activity: Notify::new(),
            reuse: crate::vless_raw_state::CarrierReuse::default(),
            returned: None,
        tls_guard: None,
    };
    let deadline = Instant::now() + BOUND;
    let mut stop = Box::pin(pool.shutdown_bounded(deadline));
    tokio::select! {
        biased;
        clean = &mut stop => panic!("shutdown missed the reserved dial: {clean}"),
        () = std::future::ready(()) => {}
    }
    assert!(pool.pool_cancel.is_cancelled());
    let caller = CancellationToken::new();
    let (registration, clean) =
        tokio::join!(pool.register_dial(slot, Ok(entry), deadline, &caller), stop);
    assert_eq!(
        registration.err().expect("late carrier").kind,
        Kind::Cancelled
    );
    assert!(clean && token.is_cancelled());
    assert!(pool.state.lock().await.carriers.is_empty());
    assert!(session.tasks.lock().await.is_empty());
    assert_eq!(
        tokio::time::timeout(BOUND, peer.read(&mut [0]))
            .await
            .expect("peer closure")
            .expect("clean EOF"),
        0
    );
}

#[tokio::test]
async fn interrupted_mux_cool_shutdown_keeps_unjoined_workers_owned() {
    let (session, _cancel, _peer) = connected_mux_cool();
    let mut first = Box::pin(session.shutdown_bounded(Instant::now() + BOUND));
    tokio::select! {
        biased;
        status = &mut first => panic!("fresh workers have not been polled yet: {status}"),
        () = std::future::ready(()) => {}
    }
    drop(first);
    assert!(!session.tasks.lock().await.is_empty());
    assert!(session.shutdown_bounded(Instant::now() + BOUND).await);
    assert!(session.tasks.lock().await.is_empty());
}
