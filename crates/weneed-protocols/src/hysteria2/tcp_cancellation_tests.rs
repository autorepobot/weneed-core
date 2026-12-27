// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::NativeStreamingWrite;
use crate::hysteria2::protocol::{
    FRAME_TYPE_TCP_REQUEST, read_tcp_request_after_type, read_varint, write_tcp_response,
};
use std::net::Ipv4Addr;
use tokio::sync::mpsc;

fn outbound(port: u16) -> Hysteria2OutboundEndpoint {
    let plan = parse_hy2_outbound(&json!({
        "tag": "hy2-test",
        "protocol": "hysteria2",
        "server": {"address":"127.0.0.1","port":port},
        "security": {"type":"tls", "settings":{"serverName":"hy2.happy.test","insecure":true}},
        "settings": {"password":"loopback", "fastOpen":false}
    }));
    Hysteria2OutboundEndpoint::prepare(
        &plan,
        crate::quic_endpoint::QuicEndpointPrepareContext {
            dial_options: None,
            platform: PlatformNetwork::default(),
            counters: Arc::new(RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(weneed_routing_core::FirstAddress),
            general_quic: NativeQuicGeneralPlan::default(),
            quic_limits: GeneralQuicLimits::default(),
        },
    )
    .expect("prepare client")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interruption {
    DropFuture,
    Cancel,
    Deadline,
}

const INTERRUPTIONS: [Interruption; 3] = [
    Interruption::DropFuture,
    Interruption::Cancel,
    Interruption::Deadline,
];

async fn serve(endpoint: &quinn::Endpoint, events: mpsc::Sender<Interruption>) {
    let conn = endpoint
        .accept()
        .await
        .expect("incoming")
        .await
        .expect("QUIC");
    let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .expect("HTTP/3");
    let request = h3.accept().await.expect("accept auth").expect("auth");
    let (headers, mut auth) = request.resolve_request().await.expect("headers");
    assert_eq!(
        headers.headers().get(HEADER_AUTH).expect("auth header"),
        "loopback"
    );
    let response = http::Response::builder()
        .status(AUTH_RESPONSE_STATUS)
        .header(HEADER_UDP, "true")
        .header(HEADER_CC_RX, "auto")
        .body(())
        .expect("auth response");
    auth.send_response(response).await.expect("accept client");
    auth.finish().await.expect("finish auth");

    for interruption in INTERRUPTIONS {
        let (_reply, mut recv) = conn.accept_bi().await.expect("TCP request");
        assert_eq!(
            read_varint(&mut recv).await.expect("request type"),
            FRAME_TYPE_TCP_REQUEST
        );
        read_tcp_request_after_type(&mut recv)
            .await
            .expect("request header");
        events
            .send(interruption)
            .await
            .expect("caller awaiting first response");
        let end = recv.read(&mut [0]).await;
        assert!(
            matches!(end, Err(quinn::ReadError::Reset(code)) if code == 0u32.into()),
            "{interruption:?}: expected stream RESET, received {end:?}"
        );
    }
    // Accepting another stream on this exact connection excludes a redial.
    let (mut send, mut recv) = conn.accept_bi().await.expect("reused connection");
    assert_eq!(
        read_varint(&mut recv).await.expect("request type"),
        FRAME_TYPE_TCP_REQUEST
    );
    read_tcp_request_after_type(&mut recv)
        .await
        .expect("recovery request");
    write_tcp_response(&mut send, true, "")
        .await
        .expect("positive response");
    let mut data = [0; 4];
    recv.read_exact(&mut data).await.expect("recovery payload");
    assert_eq!(&data, b"live");
    send.write_all(&data).await.expect("echo payload");
    send.finish().expect("finish echo");
    assert_eq!(recv.read(&mut [0]).await.expect("normal client FIN"), None);
    conn.closed().await;
    drop(h3);
}

async fn exercise(ep: &Hysteria2OutboundEndpoint, mut events: mpsc::Receiver<Interruption>) {
    let target = Destination::new(
        weneed_routing_core::Network::Tcp,
        weneed_routing_core::Host::Ip(Ipv4Addr::LOCALHOST.into()),
        80,
    );
    for interruption in INTERRUPTIONS {
        let stop = CancellationToken::new();
        // QUIC also owns real monotonic timers. Use the same clock for the
        // stream deadline and the recovery request after a warm connection.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut open = Box::pin(ep.begin_scoped(
            &target,
            deadline,
            &stop,
            Arc::new(RawSessionFacts::new()),
            None,
        ));
        tokio::select! {
            result = &mut open => panic!("request ended before peer signal: {:?}",result.err()),
            event = events.recv() => assert_eq!(event,Some(interruption)),
        }
        if interruption == Interruption::DropFuture {
            drop(open);
            continue;
        }
        let kind = if interruption == Interruption::Cancel {
            stop.cancel();
            Kind::Cancelled
        } else {
            Kind::Deadline
        };
        let error = open.await.err().expect("uncommitted request");
        assert_eq!((error.phase, error.kind), (Phase::ResponseHeader, kind));
    }
    let mut ready = ep
        .begin_scoped(
            &target,
            Instant::now() + Duration::from_secs(15),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("reuse");
    assert_eq!(ready.writer.write(b"live").await.expect("write"), 4);
    ready.writer.finish_upload().await.expect("clean FIN");
    let mut data = [0; 4];
    let mut rest = data.as_mut_slice();
    while !rest.is_empty() {
        let n = ready.reader.read(rest).await.expect("read echo");
        assert_ne!(n, 0);
        rest = &mut rest[n..];
    }
    assert_eq!(&data, b"live");
    assert_eq!(ready.reader.read(&mut [0]).await.expect("response EOF"), 0);
    drop(ready);
    ep.shutdown().await;
    assert!(ep.transport_snapshot().clean());
}

#[tokio::test]
async fn uncommitted_requests_reset_without_retiring_the_authenticated_connection() {
    let server = mini_hy2_endpoint();
    let client = outbound(server.local_addr().expect("address").port());
    let (tx, rx) = mpsc::channel(1);
    tokio::time::timeout(Duration::from_secs(90), async {
        tokio::join!(serve(&server, tx), exercise(&client, rx));
    })
    .await
    .expect("QUIC cancellation and recovery must converge");
}
