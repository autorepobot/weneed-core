// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use http::StatusCode;
use std::future::poll_fn;
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(8);

#[path = "xhttp_h2_revocation_tests.rs"]
mod revocation;

#[path = "xhttp_h2_split_close_tests.rs"]
mod split_close;

#[path = "xhttp_h2_idle_drain.rs"]
mod idle_drain;

#[path = "xhttp_h2_physical_budget.rs"]
mod physical_budget;

type Incoming = (
    http::Request<h2::RecvStream>,
    h2::server::SendResponse<Bytes>,
);

struct Peer {
    requests: mpsc::Receiver<Incoming>,
    graceful: mpsc::Sender<()>,
    task: JoinHandle<()>,
}

struct Listener {
    tcp: TcpListener,
    opened: mpsc::Sender<Peer>,
    advertised_streams: u32,
}

impl Listener {
    async fn bind() -> (Self, mpsc::Receiver<Peer>) {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (opened, peers) = mpsc::channel(4);
        (
            Self {
                tcp,
                opened,
                advertised_streams: 4,
            },
            peers,
        )
    }

    fn dial<'a>(&self, cancel: &'a CancellationToken) -> Dial<'a> {
        Dial {
            server: self.tcp.local_addr().unwrap(),
            scope: None,
            deadline: Instant::now() + WAIT,
            cancel,
        }
    }

    async fn connect(&self) -> Result<RawIo, VlessRawFailure> {
        let (client, server) = tokio::join!(
            TcpStream::connect(self.tcp.local_addr().unwrap()),
            self.tcp.accept(),
        );
        let client = client.unwrap();
        let (server, _) = server.unwrap();
        client.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        let (tx, requests) = mpsc::channel(8);
        let (graceful, mut commands) = mpsc::channel(1);
        let advertised_streams = self.advertised_streams;
        let task = tokio::spawn(async move {
            let mut server = h2::server::Builder::new()
                .initial_window_size(1024)
                .max_concurrent_streams(advertised_streams)
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            loop {
                tokio::select! {
                    Some(()) = commands.recv() => server.graceful_shutdown(),
                    request = server.accept() => match request {
                        Some(Ok(request)) => tx.try_send(request).expect("unexpected extra HTTP requests"),
                        Some(Err(_)) | None => break,
                    },
                }
            }
        });
        self.opened
            .send(Peer {
                requests,
                graceful,
                task,
            })
            .await
            .unwrap_or_else(|_| panic!("physical peer receiver dropped"));
        Ok(RawIo::Plain(client))
    }
}

fn plan(connections: u32, streams: u32) -> UploadPlan {
    configured_plan("stream-one", connections, streams)
}

fn configured_plan(mode: &str, connections: u32, streams: u32) -> UploadPlan {
    plan_with_reuse(mode, connections, streams, 0)
}

fn plan_with_reuse(mode: &str, connections: u32, streams: u32, reuse: u32) -> UploadPlan {
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"out","protocol":"vless","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},"security":{"type":"none"},
            "transport":{"type":"xhttp","settings":{"httpVersion":"h2","mode":mode,"path":"/x/",
                "xmux":{"maxConnections":connections,"maxStreamsPerConnection":streams,"scaleUpStreams":0,
                    "maxRequests":0,"maxReuseTimes":reuse,"maxReusableSecs":0}}}}],
        "route":{"final":"out"}
    });
    let config = weneed_config_adapter::parse_native_config_json(&config.to_string()).unwrap();
    UploadPlan::prepare(config.outbounds()[0].stream().unwrap()).unwrap()
}

async fn reserve(
    plan: &UploadPlan,
    tasks: &DriverRegistry,
    peer: &Listener,
    cancel: &CancellationToken,
) -> Result<Reservation, VlessRawFailure> {
    plan.pool
        .reserve(tasks, &peer.dial(cancel), SlotKind::Fixed, peer.connect())
        .await
}

async fn open(plan: &UploadPlan, slot: Reservation, cancel: &CancellationToken) -> StreamingIo {
    plan.open_duplex(slot, Instant::now() + WAIT, cancel)
        .await
        .unwrap()
}

async fn stopped(tasks: &DriverRegistry, peers: impl IntoIterator<Item = Peer>) {
    assert!(tasks.shutdown(WAIT).await);
    let state = tasks.snapshot();
    assert_eq!(state.started, state.joined);
    assert!(!state.failed);
    for peer in peers {
        peer.task.await.unwrap();
    }
}

#[tokio::test]
async fn limited_h2_window_and_remote_reset_leave_the_other_xhttp_stream_usable() {
    tokio::time::timeout(WAIT, async {
        let (listener, mut opened) = Listener::bind().await;
        let plan = plan(1, 2);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let first = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
        let mut peer = opened.recv().await.unwrap();
        let mut first = open(&plan, first, &cancel).await;
        let (mut req, mut reply) = peer.requests.recv().await.unwrap();
        assert_eq!(req.body().stream_id().as_u32(), 1);
        let second = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
        let mut second = open(&plan, second, &cancel).await;
        let (second_req, mut reset) = peer.requests.recv().await.unwrap();
        assert_eq!(second_req.body().stream_id().as_u32(), 3);
        let full = reserve(&plan, &tasks, &listener, &cancel)
            .await
            .err()
            .unwrap();
        assert_eq!(full.kind, Kind::Io(io::ErrorKind::WouldBlock));

        // Leave the first response pending, then resume the same reader after a sibling reset.
        let mut byte = [0; 1];
        let mut pending = Box::pin(first.read(&mut byte));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(pending);
        reset.send_reset(h2::Reason::CANCEL);
        let error = second.read_u8().await.unwrap_err();
        let error = error
            .get_ref()
            .unwrap()
            .downcast_ref::<h2::Error>()
            .unwrap();
        assert!(error.is_remote() && error.is_reset());
        assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
        drop((second, reset, second_req));

        let replacement = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
        let mut replacement = open(&plan, replacement, &cancel).await;
        let (req3, mut reply3) = peer.requests.recv().await.unwrap();
        assert_eq!(req3.body().stream_id().as_u32(), 5);
        reply3
            .send_response(http::Response::new(()), false)
            .unwrap()
            .send_data(Bytes::from_static(b"sibling"), true)
            .unwrap();
        let mut echoed = Vec::new();
        replacement.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"sibling");
        drop((replacement, req3, reply3));
        assert!(opened.try_recv().is_err());

        let payload = vec![0x73; 96 * 1024 + 17];
        let sending = async {
            first.write_all(&payload).await.unwrap();
            first.shutdown().await.unwrap();
        };
        let reading = async {
            let body = req.body_mut();
            let mut received = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                received.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            assert_eq!(received, payload);
        };
        tokio::join!(sending, reading);
        reply
            .send_response(http::Response::new(()), false)
            .unwrap()
            .send_data(Bytes::from_static(b"first-tail"), true)
            .unwrap();
        echoed.clear();
        first.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"first-tail");
        drop((first, req, reply));
        stopped(&tasks, [peer]).await;
    })
    .await
    .expect("H2 stream isolation or flow control stalled");
}

#[tokio::test]
async fn accepted_xhttp_stream_survives_goaway_and_new_session_dials_a_new_parent() {
    tokio::time::timeout(WAIT, async {
        let (listener, mut opened) = Listener::bind().await;
        let plan = plan(2, 4);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let slot = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
        let sender = slot.parent().sender().unwrap();
        let mut old = open(&plan, slot, &cancel).await;
        let mut peer = opened.recv().await.unwrap();
        let (old_req, mut reply) = peer.requests.recv().await.unwrap();
        let mut response = reply.send_response(http::Response::new(()), false).unwrap();
        response.send_data(Bytes::from_static(b"a"), false).unwrap();
        assert_eq!(old.read_u8().await.unwrap(), b'a');
        peer.graceful.send(()).await.unwrap();
        loop {
            if let Err(error) = sender.clone().ready().await {
                assert!(error.is_go_away());
                break;
            }
            tokio::task::yield_now().await;
        }
        let slot = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
        let mut fresh = open(&plan, slot, &cancel).await;
        let mut other = opened.recv().await.unwrap();
        let (new_req, mut next_reply) = other.requests.recv().await.unwrap();
        assert_eq!(new_req.body().stream_id().as_u32(), 1);
        next_reply
            .send_response(http::Response::new(()), false)
            .unwrap()
            .send_data(Bytes::from_static(b"new"), true)
            .unwrap();
        response.send_data(Bytes::from_static(b"bc"), true).unwrap();
        let mut tail = Vec::new();
        old.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"bc");
        tail.clear();
        fresh.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"new");
        assert!(peer.requests.try_recv().is_err());
        drop((
            old, fresh, old_req, new_req, response, reply, next_reply, sender,
        ));
        stopped(&tasks, [peer, other]).await;
    })
    .await
    .expect("H2 GOAWAY left an XHTTP stream or parent stalled");
}

#[tokio::test]
async fn a_slow_new_h2_connection_does_not_block_reuse_of_an_established_parent() {
    tokio::time::timeout(WAIT, async {
        for same_peer in [false, true] {
            let (listener, mut opened) = Listener::bind().await;
            let (other, _) = Listener::bind().await;
            let mut plan = plan(2, 4);
            plan.pool.scale_up = 1;
            let tasks = DriverRegistry::new();
            let cancel = CancellationToken::new();
            let first = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
            let peer = opened.recv().await.unwrap();
            let stop = CancellationToken::new();
            let other_dial = if same_peer {
                listener.dial(&stop)
            } else {
                other.dial(&stop)
            };
            let mut slow = Box::pin(plan.pool.reserve(
                &tasks,
                &other_dial,
                SlotKind::Fixed,
                std::future::pending(),
            ));
            poll_fn(|cx| {
                assert!(slow.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(plan.pool.budget.as_ref().unwrap().occupied(), 2);
            let sibling = tokio::time::timeout(
                Duration::from_millis(500),
                reserve(&plan, &tasks, &listener, &cancel),
            )
            .await
            .expect("waiting for a different peer held up an available parent")
            .unwrap();
            assert!(Arc::ptr_eq(&first.flow.parent, &sibling.flow.parent));
            stop.cancel();
            assert_eq!(slow.await.err().unwrap().kind, Kind::Cancelled);
            assert_eq!(plan.pool.budget.as_ref().unwrap().occupied(), 1);
            assert!(opened.try_recv().is_err());
            drop((first, sibling));
            stopped(&tasks, [peer]).await;
        }
    })
    .await
    .expect("stalled H2 dial retained the parent");
}

#[derive(Clone, Copy, Debug)]
enum LastPost {
    Excluded,
    PossiblyProcessed,
    Reset(h2::Reason),
}

async fn initial_packet_peer(mut socket: TcpStream, outcome: LastPost) -> Vec<u8> {
    let mut preface = [0; 24];
    socket.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    socket
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut body = Vec::new();
    loop {
        let mut frame = [0; 9];
        socket.read_exact(&mut frame).await.unwrap();
        let size = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
        assert!(size <= 16_384);
        let mut bytes = vec![0; size];
        socket.read_exact(&mut bytes).await.unwrap();
        let stream = u32::from_be_bytes(frame[5..9].try_into().unwrap());
        if frame[3] == 4 && frame[4] & 1 == 0 {
            socket
                .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                .await
                .unwrap();
        }
        if frame[3] == 0 {
            assert_eq!(stream, 1);
            body.extend_from_slice(&bytes);
            if frame[4] & 1 != 0 {
                break;
            }
        }
    }
    match outcome {
        LastPost::Excluded | LastPost::PossiblyProcessed => {
            let last = u32::from(matches!(outcome, LastPost::PossiblyProcessed));
            socket
                .write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            socket.write_all(&last.to_be_bytes()).await.unwrap();
            socket.write_all(&[0; 4]).await.unwrap();
        }
        LastPost::Reset(reason) => {
            socket
                .write_all(&[0, 0, 4, 3, 0, 0, 0, 0, 1])
                .await
                .unwrap();
            socket
                .write_all(&u32::from(reason).to_be_bytes())
                .await
                .unwrap();
        }
    }
    socket.shutdown().await.unwrap();
    body
}

async fn packet_after_peer_control(outcome: LastPost) {
    let (listener, mut opened) = Listener::bind().await;
    let listener = Arc::new(listener);
    let tasks = Arc::new(DriverRegistry::new());
    let cancel = CancellationToken::new();
    let dial = listener.dial(&cancel);
    let plan = Arc::new(configured_plan("packet-up", 2, 4));
    let (client, server) = tokio::join!(TcpStream::connect(dial.server), listener.tcp.accept());
    let first = tokio::spawn(initial_packet_peer(server.unwrap().0, outcome));
    let slot = plan
        .pool
        .reserve(&tasks, &dial, SlotKind::Packet, async {
            Ok(RawIo::Plain(client.unwrap()))
        })
        .await
        .unwrap();
    let redials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let redial = {
        let count = Arc::clone(&redials);
        let registry = Arc::clone(&tasks);
        let plan = Arc::clone(&plan);
        let listener = Arc::clone(&listener);
        let cancel = cancel.clone();
        PacketRedial::new(
            &tasks,
            Arc::new(move |deadline| {
                let registry = Arc::clone(&registry);
                let plan = Arc::clone(&plan);
                let listener = Arc::clone(&listener);
                let cancel = cancel.clone();
                count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let dial = Dial {
                        deadline,
                        ..listener.dial(&cancel)
                    };
                    plan.pool
                        .rotate_packet(&registry, &dial, listener.connect())
                        .await
                })
            }),
        )
    };
    let mut session = String::new();
    let mut io = plan
        .open(slot, Some(redial), dial.deadline, &cancel, async |id| {
            session.push_str(id);
            Ok(Box::new(tokio::io::empty())
                as weneed_xhttp::xhttp_client_request::XhttpDownloadStream)
        })
        .await
        .unwrap();
    let payload = b"same-packet-once";
    io.write_all(payload).await.unwrap();
    // The peer can send its terminal frame as soon as the local HTTP handoff completes.
    let flush = io.flush().await;
    assert_eq!(first.await.unwrap(), payload);
    if matches!(outcome, LastPost::Excluded) {
        flush.unwrap();
        let mut peer = opened.recv().await.unwrap();
        let (mut req, mut reply) = peer.requests.recv().await.unwrap();
        assert_eq!(req.method(), http::Method::POST);
        assert_eq!(
            req.uri().path().trim_end_matches('/'),
            format!("/x/{session}/0")
        );
        let mut received = Vec::new();
        while let Some(data) = req.body_mut().data().await {
            let data = data.unwrap();
            req.body_mut()
                .flow_control()
                .release_capacity(data.len())
                .unwrap();
            received.extend_from_slice(&data);
        }
        assert_eq!(received, payload);
        reply.send_response(http::Response::new(()), true).unwrap();
        io.shutdown().await.unwrap();
        assert_eq!(redials.load(Ordering::SeqCst), 1);
        assert!(peer.requests.try_recv().is_err());
        drop((io, req, reply));
        stopped(&tasks, [peer]).await;
    } else {
        assert!(flush.is_err() || io.shutdown().await.is_err());
        assert!(io.write_all(b"never-replay").await.is_err());
        assert_eq!(redials.load(Ordering::SeqCst), 0);
        assert!(opened.try_recv().is_err());
        drop(io);
        stopped(&tasks, []).await;
    }
}

#[tokio::test]
async fn h2_packet_retry_requires_an_excluding_goaway_watermark() {
    for outcome in [
        LastPost::Excluded,
        LastPost::PossiblyProcessed,
        LastPost::Reset(h2::Reason::CANCEL),
        LastPost::Reset(h2::Reason::REFUSED_STREAM),
    ] {
        tokio::time::timeout(WAIT, packet_after_peer_control(outcome))
            .await
            .unwrap_or_else(|_| panic!("packet cleanup stalled for {outcome:?}"));
    }
}

#[path = "native_xhttp_h2_response_tests.rs"]
mod response_tests;

#[tokio::test]
async fn a_standard_packet_post_can_progress_with_249_long_gets_on_a_250_stream_peer() {
    tokio::time::timeout(WAIT, async {
        let (mut listener, mut opened) = Listener::bind().await;
        listener.advertised_streams = 250;
        let plan = configured_plan("packet-up", 1, 0);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let dial = listener.dial(&cancel);
        let (mut upload, download) = plan
            .pool
            .reserve_pair(&tasks, &dial, SlotKind::Packet, || {
                Box::pin(listener.connect())
            })
            .await
            .unwrap();
        let mut peer = opened.recv().await.unwrap();
        let writer = upload.split_packet_writer();
        drop(upload);
        let mut first = Some(download);
        let mut held = Vec::new();
        for id in 0..249 {
            let mut slot = if let Some(slot) = first.take() {
                slot
            } else {
                plan.pool
                    .reserve(&tasks, &dial, SlotKind::Fixed, listener.connect())
                    .await
                    .unwrap()
            };
            let request = Request::get(format!("http://{}/x/{id}", dial.server))
                .version(Version::HTTP_2)
                .body(())
                .unwrap();
            let (received, _) = slot
                .submit(request, true, dial.deadline, &cancel)
                .await
                .unwrap();
            let (seen, mut reply) = peer.requests.recv().await.unwrap();
            assert_eq!(seen.uri().path(), format!("/x/{id}"));
            let body = reply.send_response(http::Response::new(()), false).unwrap();
            held.push((slot, ResponseReader::new(received), body));
        }
        let error = plan
            .pool
            .reserve(&tasks, &dial, SlotKind::Fixed, listener.connect())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, Kind::Io(io::ErrorKind::WouldBlock));
        assert_eq!(writer.parent().active.borrow().requests, 249);
        assert!(peer.requests.try_recv().is_err());
        let mut post = writer.packet_request();
        assert!(post.reserve_next_packet().await.unwrap());
        let req = Request::post(format!("http://{}/x/active/0", dial.server))
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (result, mut body) = post.submit_packet(req, false).await.unwrap();
        body.send_data(Bytes::from_static(b"normal POST"), true)
            .unwrap();
        let (request, mut reply) = peer.requests.recv().await.unwrap();
        assert_eq!(request.method(), http::Method::POST);
        let mut incoming = request.into_body();
        assert_eq!(
            incoming.data().await.unwrap().unwrap(),
            b"normal POST".as_slice()
        );
        assert!(incoming.data().await.is_none());
        reply.send_response(http::Response::new(()), true).unwrap();
        assert_eq!(result.await.unwrap().status(), StatusCode::OK);
        drop((post, incoming, reply, body));

        let (slot, mut response, mut server_body) = held.pop().unwrap();
        server_body
            .send_data(Bytes::from_static(b"released"), true)
            .unwrap();
        let mut tail = Vec::new();
        response.read_to_end(&mut tail).await.unwrap();
        assert_eq!(&tail, b"released");
        drop((slot, response, server_body));
        let available = plan
            .pool
            .reserve(&tasks, &dial, SlotKind::Fixed, listener.connect())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&available.flow.parent, &writer.flow.parent));
        drop(available);
        for (slot, mut response, mut body) in held {
            body.send_data(Bytes::new(), true).unwrap();
            assert_eq!(response.read(&mut [0]).await.unwrap(), 0);
            drop((body, slot));
        }
        assert_eq!(writer.parent().active.borrow().requests, 0);
        assert!(opened.try_recv().is_err());
        drop(writer);
        stopped(&tasks, [peer]).await;
    })
    .await
    .expect("H2 peer capacity or a held request did not drain");
}

#[path = "native_xhttp_h2_retirement_tests.rs"]
mod retirement_tests;

#[tokio::test]
async fn native_h2_slow_download_releases_window_credit_and_delivers_every_byte() {
    tokio::time::timeout(WAIT, async {
        let (listener, mut opened) = Listener::bind().await;
        let plan = plan(1, 4);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let slot = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
        let mut io = open(&plan, slot, &cancel).await;
        io.shutdown().await.unwrap();
        let mut peer = opened.recv().await.unwrap();
        let (_request, mut reply) = peer.requests.recv().await.unwrap();
        let mut body = reply.send_response(http::Response::new(()), false).unwrap();
        let initial_stream_window = usize::try_from(
            crate::h2_receive_windows::DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES,
        )
        .expect("client initial stream window fits usize");
        let expected: Vec<_> = (0u8..=250)
            .cycle()
            .take(initial_stream_window + 256 * 1024 + 17)
            .collect();
        let payload = Bytes::copy_from_slice(&expected);
        let (pending, observed) = tokio::sync::oneshot::channel();
        let send = tokio::spawn(async move {
            let mut sent = 0;
            let mut pending = Some(pending);
            while sent < payload.len() {
                let wanted = (payload.len() - sent).min(16 * 1024);
                body.reserve_capacity(wanted);
                let granted = poll_fn(|cx| {
                    let granted = body.poll_capacity(cx);
                    if granted.is_pending()
                        && sent >= initial_stream_window
                        && let Some(signal) = pending.take()
                    {
                        signal
                            .send(sent)
                            .expect("slow download observer should await blocked offset");
                    }
                    granted
                })
                .await
                .expect("HTTP/2 stream capacity poll should succeed")
                .expect("HTTP/2 stream capacity should not fail");
                let end = sent + wanted.min(granted);
                if end == sent {
                    continue;
                }
                body.send_data(payload.slice(sent..end), end == payload.len())
                    .expect("HTTP/2 server DATA frame send should succeed");
                sent = end;
            }
            sent
        });
        let blocked = observed
            .await
            .expect("HTTP/2 response sender should block once initial stream window is filled");
        assert!(blocked >= initial_stream_window && blocked < expected.len());
        assert!(!send.is_finished());
        let mut received = Vec::new();
        let mut small = [0; 919];
        loop {
            let n = io.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&small[..n]);
        }
        assert_eq!(received, expected);
        assert_eq!(send.await.unwrap(), received.len());
        assert!(opened.try_recv().is_err());
        drop(io);
        stopped(&tasks, [peer]).await;
    })
    .await
    .expect("native response reader did not release HTTP/2 window credit");
}

#[tokio::test]
async fn the_next_h2_session_waits_for_a_consumed_last_parent_to_release_its_physical_slot() {
    tokio::time::timeout(WAIT, async {
        let (listener, mut opened) = Listener::bind().await;
        let plan = plan_with_reuse("stream-one", 1, 2, 1);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let mut peers = Vec::new();
        for label in [b"first".as_slice(), b"second"] {
            let slot = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
            let mut wire = open(&plan, slot, &cancel).await;
            let mut peer = opened.recv().await.unwrap();
            let (request, mut response) = peer.requests.recv().await.unwrap();
            assert_eq!(request.body().stream_id().as_u32(), 1);
            wire.shutdown().await.unwrap();
            response
                .send_response(http::Response::new(()), false)
                .unwrap()
                .send_data(Bytes::copy_from_slice(label), true)
                .unwrap();
            let mut bytes = Vec::new();
            wire.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, label);
            drop((wire, request, response));
            peers.push(peer);
        }
        assert_eq!(tasks.snapshot().started, 2);
        assert!(opened.try_recv().is_err());
        stopped(&tasks, peers).await;
    })
    .await
    .expect("last H2 physical slot was not released");
}

#[tokio::test]
async fn dropping_packet_close_with_an_outstanding_http_response_cancels_only_its_post() {
    tokio::time::timeout(WAIT, async {
        let (listener, mut opened) = Listener::bind().await;
        let plan = configured_plan("packet-up", 1, 4);
        let tasks = Arc::new(DriverRegistry::new());
        let cancel = CancellationToken::new();
        let dial = listener.dial(&cancel);
        let slot = plan
            .pool
            .reserve(&tasks, &dial, SlotKind::Packet, listener.connect())
            .await
            .unwrap();
        let mut peer = opened.recv().await.unwrap();
        let redial = PacketRedial::new(
            &tasks,
            Arc::new(|_| Box::pin(async { panic!("held response retried") })),
        );
        let mut io = plan
            .open(slot, Some(redial), dial.deadline, &cancel, async |_| {
                Ok(Box::new(tokio::io::empty())
                    as weneed_xhttp::xhttp_client_request::XhttpDownloadStream)
            })
            .await
            .unwrap();
        io.write_all(b"once").await.unwrap();
        io.flush().await.unwrap();
        let (request, mut held) = peer.requests.recv().await.unwrap();
        let mut body = request.into_body();
        let mut contents = Vec::new();
        while let Some(data) = body.data().await {
            let data = data.unwrap();
            body.flow_control().release_capacity(data.len()).unwrap();
            contents.extend_from_slice(&data);
        }
        assert_eq!(&contents, b"once");
        let mut shutdown = Box::pin(io.shutdown());
        poll_fn(|cx| {
            assert!(shutdown.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(shutdown);
        drop(io);
        let reason = poll_fn(|cx| held.poll_reset(cx)).await.unwrap();
        assert_eq!(reason, h2::Reason::CANCEL);
        let mut next = plan
            .pool
            .reserve(&tasks, &dial, SlotKind::Fixed, listener.connect())
            .await
            .unwrap();
        let req = http::Request::get(format!("http://{}/healthy", dial.server))
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let (response, _) = next
            .submit(req, true, dial.deadline, &cancel)
            .await
            .unwrap();
        let (request, mut reply) = peer.requests.recv().await.unwrap();
        assert_eq!(request.uri().path(), "/healthy");
        reply.send_response(http::Response::new(()), true).unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        assert!(peer.requests.try_recv().is_err());
        assert!(opened.try_recv().is_err());
        drop((held, body, next));
        stopped(&tasks, [peer]).await;
    })
    .await
    .expect("cancelled HTTP response retained an H2 request");
}

#[derive(Clone, Copy, Debug)]
enum EndOrder {
    PeerSawEnd,
    QueuedEnd,
    CancelQueued,
    AbortQueued,
    OpenDrop,
}

async fn remote_end(body: &mut h2::RecvStream) -> Option<h2::Reason> {
    loop {
        match body.data().await {
            None => return None,
            Some(Ok(chunk)) => assert!(chunk.is_empty(), "extra upload payload at close"),
            Some(Err(error)) => {
                assert!(error.is_remote() && error.is_reset(), "{error:?}");
                return error.reason();
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_h2_upload_end_and_explicit_abort_keep_their_distinct_peer_outcomes() {
    use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
    use crate::vless_raw_io::{OwnedRawIo, split_direct};
    use crate::vless_raw_state::{RawCounters, RawSessionFacts};
    for order in [
        EndOrder::PeerSawEnd,
        EndOrder::QueuedEnd,
        EndOrder::CancelQueued,
        EndOrder::AbortQueued,
        EndOrder::OpenDrop,
    ] {
        tokio::time::timeout(WAIT, async {
            let (listener, mut opened) = Listener::bind().await;
            let plan = plan(1, 4);
            let tasks = DriverRegistry::new();
            let cancel = CancellationToken::new();
            let slot = reserve(&plan, &tasks, &listener, &cancel).await.unwrap();
            let stream = open(&plan, slot, &cancel).await;
            let mut peer = opened.recv().await.unwrap();
            let (request, mut respond) = peer.requests.recv().await.unwrap();
            let mut body = request.into_body();
            let facts = Arc::new(RawSessionFacts::new());
            let counters = Arc::<RawCounters>::default();
            let owned = OwnedRawIo::new(
                RawIo::XhttpH2(Box::new(stream)),
                Arc::clone(&facts),
                &counters,
            )
            .unwrap();
            let (mut reader, mut writer) =
                split_direct(owned, Arc::clone(&facts), Arc::clone(&counters));
            let payload = b"bounded-upload-finish-control";
            let (written, data) = tokio::join!(writer.write(payload), body.data());
            assert_eq!(written.unwrap(), payload.len());
            assert_eq!(data.unwrap().unwrap(), payload.as_slice());
            respond
                .send_response(http::Response::new(()), false)
                .unwrap()
                .send_data(Bytes::from_static(payload), true)
                .unwrap();
            let mut echo = Vec::new();
            let mut buffer = [0; 32];
            loop {
                let n = reader.read(&mut buffer).await.unwrap();
                if n == 0 {
                    break;
                }
                echo.extend_from_slice(&buffer[..n]);
            }
            assert_eq!(&echo, payload);
            if !matches!(order, EndOrder::OpenDrop) {
                writer.finish_upload().await.unwrap();
            }
            if matches!(order, EndOrder::PeerSawEnd) {
                assert_eq!(remote_end(&mut body).await, None);
            }
            if matches!(order, EndOrder::CancelQueued) {
                facts.cancellation.cancel();
            }
            if matches!(order, EndOrder::AbortQueued) {
                writer.abort_session();
            }
            drop((writer, reader));
            if !matches!(order, EndOrder::PeerSawEnd) {
                let expected = if matches!(order, EndOrder::QueuedEnd) {
                    None
                } else {
                    Some(h2::Reason::CANCEL)
                };
                assert_eq!(remote_end(&mut body).await, expected, "{order:?}");
            }
            drop((body, respond));
            stopped(&tasks, [peer]).await;
            assert_eq!(counters.io.values().0, 0);
        })
        .await
        .unwrap_or_else(|_| panic!("H2 upload closure stalled for {order:?}"));
    }
}
