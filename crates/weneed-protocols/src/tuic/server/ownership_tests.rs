// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::net::Ipv4Addr;
use tokio::time::timeout;

struct Pair {
    sender: quinn::Connection,
    peer: quinn::Connection,
    _server: quinn::Endpoint,
    _client: quinn::Endpoint,
}

async fn pair() -> Pair {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test identity");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(identity.cert.der().clone())
        .expect("add local root");
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let config =
        quinn::ServerConfig::with_single_cert(vec![identity.cert.der().clone()], key.into())
            .expect("server config");
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let server = quinn::Endpoint::server(config, bind).expect("bind server");
    let mut client = quinn::Endpoint::client(bind).expect("bind client");
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).expect("client config"),
    );
    let connect = client
        .connect(server.local_addr().expect("address"), "localhost")
        .expect("start local connection");
    let (peer, sender) = tokio::join!(connect, async {
        server.accept().await.expect("incoming").await
    });
    Pair {
        sender: sender.expect("server connected"),
        peer: peer.expect("client connected"),
        _server: server,
        _client: client,
    }
}

#[tokio::test]
async fn remote_close_cancels_and_joins_even_a_non_io_session_worker() {
    timeout(Duration::from_secs(45), async {
        let pair = pair().await;
        let stop = CancellationToken::new();
        let (release, released) = tokio::sync::oneshot::channel();
        let (observed, cancelled) = tokio::sync::oneshot::channel();
        let workers = async {
            stop.cancelled().await;
            observed.send(()).expect("cancellation observer");
            released.await.expect("cleanup may complete");
        };
        let supervisor = crate::quic_endpoint::supervise_server_session(
            &pair.sender,
            &stop,
            std::future::pending(),
            workers,
        );
        tokio::pin!(supervisor);
        pair.peer.close(0u32.into(), b"done");
        tokio::select! {
            result = cancelled => result.expect("worker observes close"),
            () = &mut supervisor => panic!("returned before the worker released admission"),
        }
        release.send(()).expect("worker is still owned");
        supervisor.await;
        assert!(stop.is_cancelled());
        assert!(pair.sender.close_reason().is_some());
    })
    .await
    .expect("peer close must converge");
}

#[cfg(feature = "udp-relay")]
mod replies;
