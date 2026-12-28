// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Match the Shadowsocks upload receipt to the actual same-stream H2 terminal.
use super::*;
use crate::GrpcRequestEnd;
use crate::grpc_transport::GrpcDeadlineHandle;
use crate::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite, StreamUploadEnd,
};
use crate::shadowsocks_outbound::stream_tests::{plan, prepare};
use crate::vless_raw_state::RawCounters;

async fn check_receipt(peer_stopped: bool) {
    let mut server = Server::new().await;
    let policy = GrpcCorePolicy {
        max_connections: 1,
        max_streams_per_connection: 2,
        ..GrpcCorePolicy::strict()
    };
    let pool = make_pool(connector(server.address), policy);
    let facts = facts();
    let counters = RawCounters::default();
    let io = GrpcClientIo::new(
        pool.clone(),
        Instant::now() + Duration::from_secs(30),
        facts.cancellation.clone(),
        Arc::clone(&facts),
        GrpcDeadlineHandle::default(),
    );
    let config = plan(r#"{"type":"grpc","settings":{"serviceName":"pool-control"}}"#);
    let mut stream = prepare(&config, RawIo::Grpc(Box::new(io)), &facts, &counters);
    assert_eq!(
        stream
            .writer
            .write(b"request")
            .await
            .expect("submit payload"),
        7
    );
    let mut rpc = server.request().await;
    let parent = rpc.parent;
    let mut input = rpc.request.into_body();
    let data = input
        .data()
        .await
        .expect("request frame")
        .expect("valid DATA");
    assert!(!data.is_empty());
    input
        .flow_control()
        .release_capacity(data.len())
        .expect("request credit");
    let response = Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .expect("gRPC response");
    let mut send = rpc
        .respond
        .send_response(response, false)
        .expect("response headers");
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    send.send_trailers(trailers).expect("valid response end");
    assert_eq!(
        stream
            .reader
            .read(&mut [0])
            .await
            .expect("complete strict response"),
        0
    );
    if peer_stopped {
        send.send_reset(h2::Reason::NO_ERROR);
        // A subsequent response on the same TCP connection is a causal
        // barrier for the reset. The first upload still holds its own slot.
        let sibling = pool
            .open(
                Instant::now() + Duration::from_secs(30),
                &CancellationToken::new(),
            )
            .await
            .expect("sibling");
        let next = server.request().await;
        assert_eq!(next.parent, parent);
        exchange(sibling, next, b"barrier").await;
    }
    let end = stream.writer.finish_upload().await.expect("settle upload");
    assert_eq!(stream.writer.finish_upload().await.expect("repeat"), end);
    if !peer_stopped {
        while let Some(data) = input.data().await {
            let chunk = data.expect("clean request end");
            input
                .flow_control()
                .release_capacity(chunk.len())
                .expect("remaining credit");
        }
    }
    stream.writer.close_session().await.expect("close request");
    assert_eq!(
        stream
            .writer
            .finish_upload()
            .await
            .expect("retained receipt"),
        end
    );
    drop((stream, input, send));
    let state = facts.snapshot();
    assert_eq!(counters.io.values().0, 0);
    assert!(state.transport_dropped_at.is_some());
    assert!(state.first_failure.is_none());
    let mut reuse = pool
        .open(
            Instant::now() + Duration::from_secs(30),
            &CancellationToken::new(),
        )
        .await
        .expect("reusable parent");
    assert_eq!(Some(generation(&mut reuse)), state.grpc_parent_generation);
    let next = server.request().await;
    assert_eq!(next.parent, parent);
    exchange(reuse, next, b"after upload").await;
    let snapshot = pool.shutdown().await;
    assert_eq!(snapshot.h2_connections_created, 1);
    assert_joined(snapshot);
    server.close().await;
    match state.grpc_request_end.expect("gRPC request terminal") {
        GrpcRequestEnd::PeerStoppedAfterCompleteResponse { at } => {
            assert!(peer_stopped);
            assert_eq!(end, StreamUploadEnd::GrpcPeerStopped { at });
            assert_eq!(state.write_shutdown_at, None);
        }
        GrpcRequestEnd::LocalEndSubmitted { at } => {
            assert!(!peer_stopped);
            assert_eq!(end, StreamUploadEnd::GrpcRequestEndStream { at });
            assert_eq!(state.write_shutdown_at, Some(at));
        }
    }
}

#[tokio::test]
async fn shadowsocks_preserves_verified_peer_stop_without_local_shutdown() {
    tokio::time::timeout(Duration::from_secs(60), check_receipt(true))
        .await
        .expect("peer stop");
}

#[tokio::test]
async fn shadowsocks_uses_the_actual_grpc_submission_time() {
    tokio::time::timeout(Duration::from_secs(60), check_receipt(false))
        .await
        .expect("local end");
}
