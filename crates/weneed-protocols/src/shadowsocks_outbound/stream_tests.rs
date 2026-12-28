// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A real stream writer must report what its carrier actually completed.
use super::*;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::RawCounters;
use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan};

pub(crate) fn plan(transport: &str) -> CoreConfigPlan {
    weneed_config_adapter::parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}}}}],
            "outbound":[{{
                "tag":"stream","protocol":"shadowsocks",
                "server":{{"address":"127.0.0.1","port":8080}},
                "settings":{{"method":"aes-256-gcm","password":"stream-test"}},
                "transport":{transport}
            }}],
            "route":{{"final":"stream"}}
        }}"#
    )).expect("Shadowsocks test plan")
}

pub(crate) fn prepare(
    config: &CoreConfigPlan,
    raw: RawIo,
    facts: &Arc<RawSessionFacts>,
    counters: &RawCounters,
) -> ShadowsocksUploadReady {
    let OutboundProtocolPlan::Shadowsocks(settings) = config.outbounds()[0].protocol() else {
        panic!("expected a Shadowsocks outbound");
    };
    let owned = OwnedRawIo::new(raw, Arc::clone(facts), counters).expect("own stream");
    ShadowsocksUploadReady::new(
        owned,
        EstablishmentAdmission::new(crate::NetworkAuthority::default(), None, None, false),
        settings,
        Destination::new(
            Network::Tcp,
            Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
            8080,
        ),
        Arc::new(PingPongBloomFilter::new_client()),
        None,
        #[cfg(feature = "transport-ws")]
        None,
    )
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn xhttp_upload_retains_the_request_body_boundary() {
    use crate::xhttp_h1_outbound::Client;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = plan(
        r#"{"type":"xhttp","settings":{"httpVersion":"h1","mode":"stream-one","path":"/session/"}}"#,
    );
    let opener =
        Client::prepare(config.outbounds()[0].stream().expect("stream")).expect("XHTTP client");
    let (client, mut peer) = tokio::io::duplex(65536);
    let remote = async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(peer.read_u8().await.expect("request head"));
            assert!(head.len() <= 65536, "oversized request head");
        }
        peer.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        .await
        .expect("empty finite response");
        peer.shutdown().await.expect("end response");
        let mut body = Vec::new();
        peer.read_to_end(&mut body)
            .await
            .expect("HTTP request body");
        assert!(
            body.len() > 5 && body.ends_with(b"0\r\n\r\n"),
            "request terminal missing"
        );
    };
    let local = async {
        let io = opener
            .open(
                RawIo::TestStream(client),
                None,
                opener.admit().expect("stream lease"),
                Instant::now() + Duration::from_secs(30),
                &CancellationToken::new(),
            )
            .await
            .expect("open XHTTP");
        let facts = Arc::new(RawSessionFacts::new());
        let counters = RawCounters::default();
        let mut stream = prepare(&config, RawIo::XhttpH1(Box::new(io)), &facts, &counters);
        assert_eq!(stream.writer.write(b"request").await.expect("payload"), 7);
        let end = stream.writer.finish_upload().await.expect("request end");
        assert_eq!(stream.writer.finish_upload().await.expect("same end"), end);
        assert_eq!(
            stream.reader.read(&mut [0]).await.expect("empty response"),
            0
        );
        stream.writer.close_session().await.expect("close stream");
        assert_eq!(
            stream
                .writer
                .finish_upload()
                .await
                .expect("retained receipt"),
            end
        );
        drop(stream);
        assert_eq!(counters.io.values().0, 0);
        let state = facts.snapshot();
        assert!(state.transport_dropped_at.is_some());
        assert!(state.first_failure.is_none());
        (end, state.write_shutdown_at.expect("submitted end"))
    };
    let ((), (end, at)) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(remote, local)
    })
    .await
    .expect("bounded XHTTP close");
    assert_eq!(end, StreamUploadEnd::XhttpRequestBodyFinished { at });
}

#[tokio::test]
async fn an_aborted_lazy_stream_has_no_successful_upload_receipt() {
    use tokio::io::AsyncReadExt;

    let config = plan(r#"{"type":"tcp"}"#);
    let (client, mut peer) = tokio::io::duplex(4096);
    let facts = Arc::new(RawSessionFacts::new());
    let counters = RawCounters::default();
    let mut stream = prepare(&config, RawIo::TestStream(client), &facts, &counters);
    stream.writer.abort_session();
    stream
        .writer
        .close_session()
        .await
        .expect("release without opening");
    let result = stream.writer.finish_upload().await;
    drop(stream);
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), peer.read_to_end(&mut bytes))
        .await
        .expect("released peer")
        .expect("empty request");
    assert_eq!(bytes.as_slice(), b"", "aborted stream sent request bytes");
    assert_eq!(counters.io.values().0, 0);
    assert_eq!(facts.snapshot().write_shutdown_at, None);
    assert_eq!(
        result.expect_err("no local end").kind(),
        io::ErrorKind::Interrupted
    );
}

#[tokio::test]
async fn failed_shutdown_records_the_transport_error_without_publishing_an_end() {
    use tokio::net::{TcpListener, TcpStream};
    tokio::time::timeout(Duration::from_secs(30), async {
        let config = plan(r#"{"type":"tcp"}"#);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let (client, peer) = tokio::join!(
            TcpStream::connect(listener.local_addr().expect("address")),
            listener.accept()
        );
        let (peer, _) = peer.expect("accept");
        let (release, ready) = tokio::sync::oneshot::channel();
        let raw = RawIo::ShutdownGate {
            socket: client.expect("connect"),
            ready: Some(ready),
        };
        let facts = Arc::new(RawSessionFacts::new());
        let counters = RawCounters::default();
        let mut stream = prepare(&config, raw, &facts, &counters);
        assert_eq!(
            stream
                .writer
                .write(b"request")
                .await
                .expect("committed request"),
            7
        );
        drop(release);
        let error = stream
            .writer
            .finish_upload()
            .await
            .expect_err("gate interrupted");
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        stream.writer.abort_session();
        stream
            .writer
            .close_session()
            .await
            .expect("release failed stream");
        drop((stream, peer));
        assert_eq!(counters.io.values().0, 0);
        let state = facts.snapshot();
        assert_eq!(state.write_shutdown_at, None);
        let first = state.first_failure.expect("typed transport failure");
        assert_eq!(first.protocol, Some("shadowsocks"));
        assert_eq!(first.phase, VlessRawPhase::Shutdown);
        assert_eq!(
            first.kind,
            VlessRawFailureKind::Io(io::ErrorKind::Interrupted)
        );
    })
    .await
    .expect("bounded owner cleanup");
}
