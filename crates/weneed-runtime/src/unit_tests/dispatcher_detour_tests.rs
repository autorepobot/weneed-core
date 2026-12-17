// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Detour relays are owned by the transport generation, even if a caller
//! keeps its loopback socket open while shutdown is in progress.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::loopback::{BOUND, core_policy};
use crate::tcp_outbound::raw::{RawDispatchBundle, prepare};
use crate::{AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage};

struct LiteralOnly;
impl Resolver for LiteralOnly {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn bundle(proxy_port: Option<u16>) -> RawDispatchBundle {
    let listener = crate::test_ports::reserve_v4_tcp().expect("reserve proxy port");
    let outbound = proxy_port.map_or_else(
        || serde_json::json!({"tag":"path","protocol":"direct"}),
        |port| serde_json::json!({"tag":"path","protocol":"http","server":{"address":"127.0.0.1","port":port}})
    );
    let doc = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":listener.local_addr().expect("port").port()},
            "settings":{"udpRelay":false}}],
        "outbound":[outbound],
        "route":{"final":"path"}
    });
    let config =
        weneed_config_adapter::parse_native_config_json(&doc.to_string()).expect("proxy plan");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    prepare(
        &config,
        LiteralOnly,
        FirstAddress,
        platform,
        core_policy(),
        None,
        None,
    )
    .expect("detour owner")
}

#[tokio::test(flavor = "current_thread")]
async fn dispatcher_shutdown_waits_for_its_live_relay() {
    let mut bundle = bundle(None);
    let mut owner = bundle.take_transports().expect("transport owner");
    owner
        .publish_runtime(&tokio::runtime::Handle::current())
        .expect("publish runtime");
    let platform = bundle.platform.clone().with_detour_index(Some(0));
    let dialer = platform.tcp_detour_dialer().expect("direct detour");
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let deadline = Instant::now() + BOUND;
    let mut client = dialer
        .connect_tcp(addr, deadline, CancellationToken::new())
        .await
        .expect("detour");
    let (mut peer, _) = tokio::time::timeout(BOUND, target.accept())
        .await
        .expect("accept deadline")
        .expect("accepted");
    tokio::time::timeout(BOUND, async {
        client.write_all(b"x").await.expect("upload");
        assert_eq!(peer.read_u8().await.expect("target read"), b'x');
        peer.write_all(b"y").await.expect("download");
        assert_eq!(client.read_u8().await.expect("reply"), b'y');
    })
    .await
    .expect("round trip");
    assert_eq!(bundle.registry.len(), 1);
    owner.stop_endpoints(Instant::now(), BOUND).await;
    assert!(
        bundle.registry.is_empty(),
        "{} detour sessions still registered",
        bundle.registry.len()
    );
    assert!(
        dialer
            .connect_tcp(addr, Instant::now() + BOUND, CancellationToken::new())
            .await
            .is_err()
    );
    assert!(owner.shutdown(Instant::now(), BOUND).await.tasks_clean());
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_rejects_an_incomplete_detour_without_waiting_for_the_caller() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("stalled proxy");
    let address = listener.local_addr().expect("proxy address");
    let mut bundle = bundle(Some(address.port()));
    let mut owner = bundle.take_transports().expect("transport owner");
    owner
        .publish_runtime(&tokio::runtime::Handle::current())
        .expect("bind runtime");
    let dialer = bundle
        .platform
        .clone()
        .with_detour_index(Some(0))
        .tcp_detour_dialer()
        .expect("proxy detour");
    let mut opening =
        Box::pin(dialer.connect_tcp(address, Instant::now() + BOUND, CancellationToken::new()));
    let (mut peer, _) = tokio::select! {
        result = &mut opening => panic!("proxy completed before accepting: {result:?}"),
        accepted = listener.accept() => accepted.expect("accept HTTP CONNECT"),
        () = tokio::time::sleep(BOUND) => panic!("no proxy connection"),
    };
    let mut prefix = [0; 8];
    tokio::time::timeout(BOUND, peer.read_exact(&mut prefix))
        .await
        .expect("CONNECT deadline")
        .expect("CONNECT method");
    assert_eq!(&prefix, b"CONNECT ");
    assert_eq!(bundle.registry.len(), 1);
    owner.stop_endpoints(Instant::now(), BOUND).await;
    assert!(
        bundle.registry.is_empty(),
        "dial registration outlived its owner"
    );
    assert!(matches!(
        opening.await,
        Err(crate::PlatformNetworkError::Cancelled)
    ));
    assert!(owner.shutdown(Instant::now(), BOUND).await.tasks_clean());
}

#[test]
fn a_detour_survives_the_callers_runtime_and_retires_on_its_own_runtime() {
    let primary = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("transport runtime");
    let caller = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("dialer runtime");
    let mut bundle = bundle(None);
    let owner = bundle.take_transports().expect("transport owner");
    owner
        .publish_runtime(primary.handle())
        .expect("bind runtime");
    assert!(owner.publish_runtime(caller.handle()).is_err());
    let dialer = bundle
        .platform
        .clone()
        .with_detour_index(Some(0))
        .tcp_detour_dialer()
        .expect("dispatcher detour");
    let listener = primary
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .expect("target");
    let address = listener.local_addr().expect("target address");
    let mut socket = caller
        .block_on(dialer.connect_tcp(address, Instant::now() + BOUND, CancellationToken::new()))
        .expect("create detour");
    drop(caller);
    primary.block_on(async {
        tokio::time::timeout(BOUND, async {
            let (mut target, _) = listener.accept().await.expect("accept target");
            socket
                .write_all(b"a")
                .await
                .expect("send after caller exit");
            assert_eq!(target.read_u8().await.expect("target payload"), b'a');
            target.write_all(b"b").await.expect("send reply");
            assert_eq!(socket.read_u8().await.expect("response payload"), b'b');
            assert!(owner.shutdown(Instant::now(), BOUND).await.tasks_clean());
        })
        .await
        .expect("detour deadline");
    });
    assert!(bundle.registry.is_empty());
}
