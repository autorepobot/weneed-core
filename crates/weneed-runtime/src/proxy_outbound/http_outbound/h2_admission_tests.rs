// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Duration;

use tokio::sync::oneshot;
use weneed_routing_core::{FirstAddress, Host, Network};

use super::*;
use crate::native_socks_transport::NativeSocksRead;

struct RequireLease;

impl crate::PlatformSocketPolicy for RequireLease {
    fn requires_network_path(&self) -> bool {
        true
    }

    fn protect(
        &self,
        _: crate::PlatformSocketDescriptor,
        _: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        Ok(())
    }
}

pub(super) fn endpoint(port: u16, authority: crate::NetworkAuthority) -> HttpOutboundEndpoint {
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"udpRelay":false}}],
        "outbound":[{"tag":"out","protocol":"http",
                "server":{"address":"127.0.0.1","port":port},
                "dial":{"tcpFastOpen":cfg!(windows)},"settings":{"httpVersion":"h2"}}],
        "route":{"final":"out"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&config.to_string())
        .expect("cleartext H2 proxy plan");
    let platform = PlatformNetwork::new(
        Arc::new(RequireLease),
        crate::PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority)
    .with_outbound_dial(weneed_platform_net::platform_network::OutboundDialConfig {
        tcp_fast_open: Some(cfg!(windows)),
        ..Default::default()
    });
    HttpOutboundEndpoint::prepare(
        &plan.outbounds()[0],
        platform,
        None,
        Arc::new(RawCounters::default()),
        None,
        Arc::new(FirstAddress),
    )
    .expect("prepare H2 proxy")
}

async fn serve_tunnel(
    listener: &tokio::net::TcpListener,
    mut release: oneshot::Receiver<()>,
    done: oneshot::Receiver<()>,
) {
    let (tcp, _) = listener.accept().await.expect("loopback connection");
    let mut peer = h2::server::handshake(tcp).await.expect("H2 handshake");
    let (request, mut response) = peer.accept().await.expect("CONNECT").expect("request");
    assert_eq!(request.method(), Method::CONNECT);
    let mut sender = response
        .send_response(http::Response::new(()), false)
        .expect("response");
    tokio::select! {
        result = &mut release => result.expect("release after validating admission"),
        extra = peer.accept() => panic!("unexpected CONNECT before release: {extra:?}"),
    }
    sender
        .send_data(Bytes::from_static(b"retained"), true)
        .expect("retained path data");
    tokio::select! {
        result = done => result.expect("client observed the full response"),
        extra = peer.accept() => panic!("unexpected CONNECT on retired selection: {extra:?}"),
    }
}

#[tokio::test]
async fn h2_proxy_rechecks_new_work_but_retains_an_established_tunnel_across_selection() {
    let authority = crate::NetworkAuthority::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let ep = endpoint(
        listener.local_addr().expect("local address").port(),
        authority.clone(),
    );
    let (release_tx, release_rx) = oneshot::channel();
    let (done_tx, done_rx) = oneshot::channel();
    let limit = Duration::from_secs(30);
    let client = async {
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + limit;
        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::from([192, 0, 2, 1])), 443);
        let mut tunnel = ep
            .begin_h2_pooled(
                &dest,
                deadline,
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .expect("publish H2 tunnel");
        assert!(tunnel.network_lease_id.is_some());
        let ready = ep
            .try_take_ready_pooled_h2(None, deadline, &cancel)
            .await
            .expect("initial cache lookup")
            .expect("pooled connection");
        authority
            .apply_snapshot(crate::NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 2,
                default_ipv4: Some(crate::PathId(2)),
                paths: vec![
                    crate::NetworkPath::new(crate::PathId(1), None),
                    crate::NetworkPath::new(crate::PathId(2), None),
                ],
                resolver_view: 1,
            })
            .expect("switch default while retaining the old binding");
        assert!(
            ep.try_take_ready_pooled_h2(None, deadline, &cancel)
                .await
                .expect("lookup after path change")
                .is_none(),
            "stale parent reused"
        );
        let late = ep
            .open_h2_connect_stream(
                ready,
                &dest,
                deadline,
                &cancel,
                Arc::new(RawSessionFacts::new()),
            )
            .await;
        assert!(late.is_err(), "late CONNECT passed a stale selection");
        release_tx.send(()).expect("release server");
        let mut buffer = [0; 8];
        let mut offset = 0;
        while offset < buffer.len() {
            let n = NativeSocksRead::read(&mut tunnel.reader, &mut buffer[offset..])
                .await
                .expect("old path remains valid");
            assert_ne!(n, 0, "early EOF on retained tunnel");
            offset += n;
        }
        assert_eq!(&buffer, b"retained");
        done_tx.send(()).expect("server still driving");
        tunnel
    };
    let (tunnel, ()) = Box::pin(tokio::time::timeout(limit, async {
        tokio::join!(client, serve_tunnel(&listener, release_rx, done_rx))
    }))
    .await
    .expect("H2 tunnel and retained traffic must finish");
    drop(tunnel);
    ep.shutdown_pool().await;
}
