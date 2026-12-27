// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive the dedicated client over genuine TLS, including a response
//! terminal, GOAWAY and missing `close_notify` delivered in one read flight.

use super::{RawSessionFacts, RawTlsAsyncStream, drain_server, established};
use crate::legacy_http::h2_stream::ClientIo;
use crate::vless_raw_io::RawIo;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn exchange(notify: bool) {
    let config = weneed_config_adapter::parse_native_config_json(r#"{
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"out","protocol":"vless","server":{"address":"127.0.0.1","port":443},
          "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
          "security":{"type":"tls","settings":{"serverName":"raw.test"}},
          "transport":{"type":"http","settings":{"httpVersion":"h2","host":"raw.test","path":"/test","method":"PUT"}}}],
        "route":{"final":"out"}
    }"#).expect("test plan");
    let plan = config.outbounds()[0]
        .stream()
        .expect("stream")
        .legacy_http()
        .expect("H2");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let (client, peer) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let (mut wire, _) = peer.expect("accept");
    let (client_tls, mut server_tls) = established();
    let facts = Arc::new(RawSessionFacts::new());
    let client = RawIo::Tls(Box::new(RawTlsAsyncStream::new(
        client.expect("connect"),
        client_tls,
        Arc::clone(&facts),
    )));
    let (submitted, wait) = tokio::sync::oneshot::channel();
    let remote = async {
        let mut input = [0; 4096];
        assert_ne!(wire.read(&mut input).await.expect("client preface"), 0);
        server_tls
            .writer()
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
            .expect("headers");
        wire.write_all(&drain_server(&mut server_tls))
            .await
            .expect("send headers");
        wait.await.expect("upload completed");
        server_tls
            .writer()
            .write_all(&[
                0, 0, 1, 0, 1, 0, 0, 0, 1, b'x', 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
            ])
            .expect("DATA with GOAWAY");
        if notify {
            server_tls.send_close_notify();
        }
        wire.write_all(&drain_server(&mut server_tls))
            .await
            .expect("write TLS tail");
        wire.shutdown().await.expect("peer FIN");
        wire.read_to_end(&mut Vec::new())
            .await
            .expect("drain remaining client records");
    };
    let business = async {
        let mut stream = ClientIo::open(client, true, plan)
            .await
            .expect("open legacy H2");
        stream.shutdown().await.expect("submit upload");
        submitted.send(()).expect("peer ready");
        let mut data = Vec::new();
        let result = stream.read_to_end(&mut data).await;
        assert_eq!(data, b"x", "do not discard verified response");
        if notify {
            assert_eq!(result.expect("authenticated close"), 1);
            assert!(facts.snapshot().tls_peer_close_notify_at.is_some());
        } else {
            assert_eq!(
                result.expect_err("GOAWAY cannot authenticate EOF").kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert!(facts.snapshot().tls_peer_close_notify_at.is_none());
        }
    };
    tokio::join!(remote, business);
}

#[tokio::test]
async fn dedicated_h2_requires_tls_close_notify_after_normal_goaway() {
    for notify in [true, false] {
        tokio::time::timeout(Duration::from_secs(30), exchange(notify))
            .await
            .expect("TLS exchange");
    }
}
