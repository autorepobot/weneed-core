// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pair H1 uploads with live H1 and H2 downloads. Hold both target replies
//! until the client observes graceful retirement of the HTTP/2 parent.
use super::*;
use weneed_stream_transport::http1::{H1BodyFraming, H1ChunkDecoder};
use weneed_xhttp::xhttp_client_request::materialize_stream_template_with_version;
use weneed_xhttp::xhttp_packet_materialize::materialize_stream_request;

pub(super) async fn pair(client: &Client, session: &str) -> TcpStream {
    let target = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback target");
    let port = target.local_addr().expect("listener").port();
    let mut payload =
        Vec::from(b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01");
    payload.extend_from_slice(&port.to_be_bytes());
    payload.extend_from_slice(b"\x01\x7f\x00\x00\x01before");
    let parts = client.packet(session, 0, &payload.into());
    assert_eq!(
        post_h1(client.connect(b"http/1.1").await, &parts).await,
        StatusCode::OK
    );
    let (mut app, _) = target.accept().await.expect("target connected");
    let mut received = [0; 6];
    app.read_exact(&mut received)
        .await
        .expect("request delivered");
    assert_eq!(&received, b"before");
    app
}

async fn open_h1(client: &Client, session: &str) -> Tls {
    let mut tls = client.connect(b"http/1.1").await;
    let layout = client
        .download
        .freeze(session, &mut SystemPacketRequestRandom::new())
        .expect("GET layout");
    let parts = materialize_stream_request(&layout).expect("H1 GET");
    let request = encode_h1_packet(&parts, NAME, H1CodecLimits::default()).expect("GET request");
    tls.write_all(request.bytes()).await.expect("write GET");
    tls.flush().await.expect("flush GET");
    tls
}

async fn read_h1_head(tls: &mut Tls) -> Vec<u8> {
    let limits = H1CodecLimits::default();
    let mut buffer = Vec::new();
    loop {
        let size = tls.read_buf(&mut buffer).await.expect("GET response");
        assert_ne!(size, 0, "EOF before GET response");
        if let H1HeadDecode::Complete { head, consumed } =
            decode_h1_response_head(&buffer, "GET", limits).expect("GET head")
        {
            assert_eq!(head.status(), 200);
            assert_eq!(head.framing(), H1BodyFraming::Chunked);
            buffer.drain(..consumed);
            return buffer;
        }
    }
}

async fn complete_h1(mut tls: Tls) {
    let mut buffer = read_h1_head(&mut tls).await;
    let mut decoder = H1ChunkDecoder::new_streaming(H1CodecLimits::default());
    let mut body = Vec::new();
    loop {
        let progress = decoder.decode(&buffer, &mut body).expect("GET body");
        assert_eq!(progress.consumed(), buffer.len());
        if progress.is_complete() {
            break;
        }
        buffer.clear();
        let size = tls.read_buf(&mut buffer).await.expect("GET chunk");
        assert_ne!(size, 0, "the final GET chunk was lost");
    }
    assert_eq!(body, b"\x00\x00after");
    tls.shutdown().await.expect("close H1 after GET");
    assert_eq!(tls.read(&mut [0]).await.expect("peer close"), 0);
}

struct ActiveDownloads {
    h1: Tls,
    h1_app: TcpStream,
    h2_app: TcpStream,
    response: h2::client::ResponseFuture,
    sender: h2::client::SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<Result<(), h2::Error>>,
}

async fn open_downloads(client: &Client) -> ActiveDownloads {
    let mut random = SystemPacketRequestRandom::new();
    let h1_session = client
        .upload
        .generate_session_id(&mut random)
        .expect("H1 session");
    let h1 = open_h1(client, &h1_session).await;
    let h1_app = pair(client, &h1_session).await;
    let session = client
        .upload
        .generate_session_id(&mut random)
        .expect("mixed session");
    let get = materialize_stream_template_with_version(
        &client.download,
        &session,
        &mut random,
        Version::HTTP_2,
    )
    .expect("GET template");
    let mut tls = client.connect(b"h2").await;
    tls.enable_h2_peer_eof();
    let (sender, driver) = h2::client::handshake(tls).await.expect("H2 parent");
    let driver = tokio::spawn(driver);
    let mut sender = sender.ready().await.expect("ready");
    let (response, request) = sender.send_request(get, true).expect("GET");
    drop(request);

    let h2_app = pair(client, &session).await;
    ActiveDownloads {
        h1,
        h1_app,
        h2_app,
        response,
        sender,
        driver,
    }
}

async fn observe_goaway(sender: &h2::client::SendRequest<Bytes>) {
    loop {
        if let Err(end) = sender.clone().ready().await {
            assert!(
                end.is_go_away(),
                "expected graceful parent retirement: {end:?}"
            );
            break;
        }
        tokio::task::yield_now().await;
    }
}

async fn finish(downloads: ActiveDownloads) {
    let ActiveDownloads {
        h1,
        mut h1_app,
        mut h2_app,
        response,
        sender,
        driver,
    } = downloads;
    for app in [&mut h1_app, &mut h2_app] {
        app.write_all(b"after").await.expect("in-flight response");
        app.shutdown().await.expect("finish response");
    }
    complete_h1(h1).await;
    let mut response = response.await.expect("GET response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.body_mut().data().await {
        bytes.extend_from_slice(&chunk.expect("complete H2 response"));
    }
    assert_eq!(bytes, b"\x00\x00after");
    drop((response, sender));
    driver
        .await
        .expect("driver joined")
        .expect("clean HTTP/2 close");
}

#[test]
fn verified_inflight_download_survives_goaway_on_a_trust_extension() {
    with_listener(
        "vless",
        Authentication::Mutual,
        async |core, client, dir, next| {
            let downloads = open_downloads(client).await;
            advance_generation(core, dir, next).await;
            observe_goaway(&downloads.sender).await;
            finish(downloads).await;
        },
    );
}

#[test]
fn ordinary_tls_delivers_both_downloads_and_releases_the_carriers() {
    with_listener(
        "vless",
        Authentication::ServerOnly,
        async |_, client, _, _| {
            finish(open_downloads(client).await).await;
        },
    );
}

#[path = "xhttp_live_revocation.rs"]
mod revocation;
