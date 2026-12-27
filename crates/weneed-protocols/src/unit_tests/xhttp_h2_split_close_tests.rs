// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The last half must observe the split POST result. The first half must
//! remain independent, including on a connection shared by both requests.

use super::*;

#[derive(Clone, Copy)]
enum Reply {
    Ok,
    Rejected,
    Silent,
}

async fn check_last_half(get_first: bool, reply: Reply) {
    let (listener, mut opened) = Listener::bind().await;
    let plan = configured_plan("stream-up", 1, 2);
    let tasks = DriverRegistry::new();
    let cancel = CancellationToken::new();
    let post = reserve(&plan, &tasks, &listener, &cancel)
        .await
        .expect("POST slot");
    let mut peer = opened.recv().await.expect("peer");
    let get = reserve(&plan, &tasks, &listener, &cancel)
        .await
        .expect("GET slot");
    let mut io = plan
        .open_shared(post, get, None, Instant::now() + WAIT, &cancel)
        .await
        .expect("split stream");
    let (get, mut download) = peer.requests.recv().await.expect("GET");
    let (post, mut upload) = peer.requests.recv().await.expect("POST");
    assert_eq!(get.method(), http::Method::GET);
    assert_eq!(post.method(), http::Method::POST);
    let mut body = post.into_body();
    let mut buffer = [0_u8; 1];
    if get_first {
        download
            .send_response(http::Response::new(()), true)
            .expect("end GET");
        assert_eq!(io.read(&mut buffer).await.expect("GET only"), 0);
    }
    io.write_all(b"after").await.expect("upload");
    if !get_first {
        io.shutdown().await.expect("POST only");
        download
            .send_response(http::Response::new(()), true)
            .expect("end GET");
    }
    let collect = async {
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("POST ended without a reset");
            bytes.extend_from_slice(&chunk);
            body.flow_control()
                .release_capacity(chunk.len())
                .expect("credit");
        }
        assert_eq!(bytes, b"after");
    };
    // Leave the response open until a real request END_STREAM is observed.
    {
        let last = async {
            if get_first {
                io.shutdown().await
            } else {
                io.read(&mut buffer).await.map(|count| assert_eq!(count, 0))
            }
        };
        tokio::pin!(last);
        tokio::select! {
            biased;
            result = &mut last => panic!("returned before POST response: {result:?}"),
            () = collect => {}
        }
        match reply {
            Reply::Silent => {
                tokio::time::pause();
                // Poll with the second half ready, even if GET had yet to be
                // dispatched at the instant the peer received the POST end.
                assert_eq!(
                    last.await.expect_err("POST timeout").kind(),
                    io::ErrorKind::TimedOut
                );
                tokio::time::resume();
            }
            Reply::Ok | Reply::Rejected => {
                let status = if matches!(reply, Reply::Ok) {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                };
                let headers = http::Response::builder()
                    .status(status)
                    .body(())
                    .expect("headers");
                upload
                    .send_response(headers, true)
                    .expect("final POST response");
                if matches!(reply, Reply::Ok) {
                    last.await.expect("successful POST");
                } else {
                    assert_eq!(
                        last.await.expect_err("bad status").kind(),
                        io::ErrorKind::ConnectionRefused
                    );
                }
            }
        }
    }
    if !matches!(reply, Reply::Ok) {
        let kind = if matches!(reply, Reply::Silent) {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::ConnectionRefused
        };
        assert_eq!(
            io.read(&mut buffer).await.expect_err("sticky read").kind(),
            kind
        );
        assert_eq!(io.shutdown().await.expect_err("sticky close").kind(), kind);
    }
    drop((get, body, download, upload));
    drop(io);
    stopped(&tasks, [peer]).await;
}

#[tokio::test]
async fn last_half_validates_the_post_after_either_download_or_upload_finished_first() {
    tokio::time::timeout(WAIT * 4, async {
        for get_first in [true, false] {
            for reply in [Reply::Ok, Reply::Rejected] {
                check_last_half(get_first, reply).await;
            }
        }
    })
    .await
    .expect("final POST validation");
}

#[tokio::test]
async fn silent_post_cannot_retain_a_completed_pair() {
    tokio::time::timeout(WAIT * 4, check_last_half(true, Reply::Silent))
        .await
        .expect("final POST deadline");
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn whole_datagram_close_awaits_an_h2_post_even_with_a_live_get() {
    tokio::time::timeout(WAIT * 4, async {
        let (listener, mut opened) = Listener::bind().await;
        let plan = configured_plan("stream-up", 1, 2);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let post = reserve(&plan, &tasks, &listener, &cancel).await.expect("POST slot");
        let mut peer = opened.recv().await.expect("peer");
        let get = reserve(&plan, &tasks, &listener, &cancel).await.expect("GET slot");
        let mut io = plan.open_shared(post, get, None, Instant::now() + WAIT, &cancel)
            .await.expect("split");
        let close = CancellationToken::new();
        io.session.datagram_close = Some(close.clone());
        let (get, mut download) = peer.requests.recv().await.expect("GET");
        let (post, mut upload) = peer.requests.recv().await.expect("POST");
        assert_eq!(get.method(), http::Method::GET);
        assert_eq!(post.method(), http::Method::POST);
        let mut response = download.send_response(http::Response::new(()), false).expect("GET open");
        let mut body = post.into_body();
        io.shutdown().await.expect("directional finish");
        assert_eq!(remote_end(&mut body).await, None);
        response.send_data(Bytes::from_static(b"L"), false).expect("late reply");
        assert_eq!(io.read_u8().await.expect("GET still live"), b'L');
        close.cancel();
        let mut done = Box::pin(io.shutdown());
        tokio::select! {
            biased;
            result = &mut done => panic!("returned before POST confirmation: {result:?}"),
            reset = poll_fn(|cx| response.poll_reset(cx)) => {
                assert_eq!(reset.expect("GET released"), h2::Reason::CANCEL);
            }
        }
        upload.send_response(http::Response::new(()), true).expect("POST not reset");
        done.await.expect("complete response");
        io.shutdown().await.expect("idempotent shutdown");
        drop((get, body, response, upload, io));
        stopped(&tasks, [peer]).await;
    }).await.expect("POST retirement");
}
