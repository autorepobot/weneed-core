// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A VMess-style protocol end does not itself carry a QUIC request FIN.
//! Exercise the real legacy executor with the final request bytes withheld.
use crate::CancellationToken;
use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use weneed_h3_transport::{
    client::start_http3,
    endpoint::{H3EndpointOwner, STEP_TIMEOUT},
    error::H3Error,
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};
use weneed_xhttp::{
    XhttpH3PacketEndpointObserver,
    xhttp_h2_application_router::XhttpH2LegacyKind,
    xhttp_h2_legacy::{
        H3LegacyRequestContext, XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyDispatchError,
        XhttpH2LegacyExecutor,
    },
    xhttp_session_registry::XhttpSessionRegistry,
};

fn executor(registry: XhttpSessionRegistry, stop: CancellationToken) -> XhttpH2LegacyExecutor {
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"vless","listen":{"address":"127.0.0.1","port":443},
            "settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}]},
            "transport":{"type":"xhttp","settings":{"mode":"stream-up"}},"security":{"type":"none"}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let config =
        weneed_config_adapter::parse_native_config_json(&config.to_string()).expect("plan");
    let plan = config.inbounds()[0]
        .stream()
        .expect("stream")
        .xhttp()
        .expect("transport");
    XhttpH2LegacyExecutor::spawn(
        plan,
        registry,
        XhttpH2LegacyApplicationDispatcher::new(|_| Err(XhttpH2LegacyDispatchError::Closed)),
        stop,
        Duration::from_millis(5),
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Tail {
    Fin,
    Data,
    Buffered,
    Missing,
    FailedApplication,
    BufferedWithoutFin,
    Withdrawal,
    WithdrawalAfterFin,
}

async fn exchange(tail: Tail) {
    let addr = (Ipv4Addr::LOCALHOST, 0).into();
    let cert = rcgen::generate_simple_self_signed(vec!["h3.test".to_owned()]).expect("certificate");
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let leaf = CertificateDer::from(cert.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(leaf.clone()).expect("root");
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(
        addr,
        tls::server_config(vec![leaf], key.into()).expect("server TLS"),
        &counts,
        &tracked,
    )
    .expect("server");
    let endpoint = quinn::Endpoint::client(addr).expect("client");
    let dial = endpoint
        .connect_with(
            tls::client_config(roots).expect("client TLS"),
            owner.local_addr().expect("address"),
            "h3.test",
        )
        .expect("connect");
    let (client, server) = tokio::join!(dial, H3ServerConnection::accept(&owner, &counts));
    let client = client.expect("QUIC connection");
    let mut server = server.expect("H3 connection");
    let (_driver, mut sender) = start_http3(&client).await.expect("H3 sender");
    let mut post = sender
        .send_request(
            http::Request::post("https://h3.test/s")
                .body(())
                .expect("head"),
        )
        .await
        .expect("POST");
    post.send_data(Bytes::from_static(b"end"))
        .await
        .expect("terminal");
    if tail == Tail::WithdrawalAfterFin {
        post.finish().await.expect("full POST");
    }
    if matches!(tail, Tail::Buffered | Tail::BufferedWithoutFin) {
        post.send_data(Bytes::from_static(b"xx"))
            .await
            .expect("buffered");
        if tail == Tail::Buffered {
            post.finish().await.expect("early FIN");
        }
    }
    let mut request = server.recv_request(&counts).await.expect("request");
    let observer = XhttpH3PacketEndpointObserver::new(Arc::clone(&counts), Arc::default());
    let stop = CancellationToken::new();
    let registry = XhttpSessionRegistry::spawn(stop.clone()).expect("registry");
    let mut application = registry.claim_legacy_application("s").expect("application");
    let handler = executor(registry.clone(), stop.clone());
    let context = H3LegacyRequestContext {
        kind: XhttpH2LegacyKind::StreamUp {
            session_id: "s".into(),
        },
        headers: http::HeaderMap::new(),
        padding_eligible: false,
        resolved_peer: None,
    };
    let result = {
        let service = handler.handle_h3(&mut request, context, &observer, || {});
        tokio::pin!(service);
        let mut buf = [0; 3];
        let mut used = 0;
        while let Some(space) = buf.get_mut(used..).filter(|s| !s.is_empty()) {
            let chunk = tokio::select! {
                _ = &mut service => panic!("request stopped before we read it"),
                n = application.upload.read_async(space, true) => n.expect("terminal"),
            };
            assert_ne!(chunk, 0);
            used += chunk;
        }
        assert_eq!(&buf, b"end");
        let marker = application.control.upload_boundary();
        marker.consumed(buf.len());
        if matches!(tail, Tail::Buffered | Tail::BufferedWithoutFin) {
            // The carrier has fully drained before the application parser
            // declares its terminal. Keep the response uncommitted.
            let mut pending = Vec::new();
            loop {
                let mut trailer = [0; 2];
                let n = tokio::select! {
                    _ = &mut service => panic!("premature response"),
                    count = application.upload.read_async(&mut trailer, true) => count.expect("suffix"),
                };
                if n == 0 {
                    break;
                }
                pending.extend_from_slice(trailer.get(..n).expect("receive bounds"));
                if pending.len() == 2 && tail == Tail::BufferedWithoutFin {
                    break;
                }
            }
            assert_eq!(pending, b"xx");
        }
        if matches!(tail, Tail::Withdrawal | Tail::WithdrawalAfterFin) {
            marker.track_application();
            if tail == Tail::WithdrawalAfterFin {
                let mut extra = [0];
                let count = tokio::select! {
                    _ = &mut service => panic!("acknowledged before the GET ended"),
                    read = application.upload.read_async(&mut extra, true) => read.expect("request end"),
                };
                assert_eq!(count, 0);
            }
            marker.response_aborted().cancel();
            // Model an admitted relay that successfully exits after losing
            // the GET. The POST still needs its own complete request body.
            marker.complete_application();
        } else {
            marker.protocol_finished();
        }
        if tail == Tail::FailedApplication {
            application.control.cancel_with_error();
        } else {
            application.control.cancel();
        }
        if tail == Tail::Data {
            post.send_data(Bytes::from_static(b"extra"))
                .await
                .expect("late DATA");
        }
        if matches!(tail, Tail::Data | Tail::Fin) {
            post.finish().await.expect("FIN");
        }
        service.await.map_err(|failure| failure.error)
    };
    match tail {
        Tail::Fin | Tail::WithdrawalAfterFin => {
            result.expect("normal FIN");
            assert!(!application.control.error_termination());
        }
        Tail::FailedApplication => {
            result.expect("application error must not invent additional request data");
            assert!(application.control.error_termination());
        }
        Tail::BufferedWithoutFin => {
            assert!(
                matches!(&result,Err(H3Error::Protocol(reason)) if reason.contains("data") || reason.contains("payload")),
                "expected surplus rather than timeout: {result:?}"
            );
        }
        Tail::Missing | Tail::Data | Tail::Buffered | Tail::Withdrawal => {
            assert!(
                matches!(result, Err(H3Error::Protocol(_))),
                "malformed suffix: {result:?}"
            );
        }
    }
    drop((request, post, application));
    stop.cancel();
    server.shutdown().await.expect("server shutdown");
    owner.close_and_drain().await.expect("endpoint drained");
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
}

#[tokio::test]
async fn application_failure_keeps_count_after_request_terminal() {
    tokio::time::timeout(
        STEP_TIMEOUT * 3,
        Box::pin(exchange(Tail::FailedApplication)),
    )
    .await
    .expect("cancelled application");
}

#[tokio::test]
async fn withdrawing_get_requires_a_complete_post_before_confirming_on_quic() {
    for tail in [Tail::WithdrawalAfterFin, Tail::Withdrawal] {
        tokio::time::timeout(STEP_TIMEOUT * 3, Box::pin(exchange(tail)))
            .await.expect("HTTP/3 request completion");
    }
}

#[tokio::test]
async fn buffered_surplus_is_detected_before_the_fin_deadline() {
    tokio::time::timeout(
        STEP_TIMEOUT * 3,
        Box::pin(exchange(Tail::BufferedWithoutFin)),
    )
    .await
    .expect("additional data");
}

#[tokio::test]
async fn protocol_end_accepts_only_a_clean_h3_request_fin() {
    for tail in [Tail::Fin, Tail::Data, Tail::Buffered, Tail::Missing] {
        tokio::time::timeout(STEP_TIMEOUT * 3, Box::pin(exchange(tail)))
            .await
            .expect("bounded request");
    }
}
