// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::{NativeSocksWrite, NativeStreamingWrite};
use crate::vless_raw_io::{OwnedRawIo, split_direct};
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt as _;

const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(10);

#[path = "xhttp_h1_release_tests.rs"]
mod release_tests;

fn client(max_entries: usize, per_entry: usize) -> Client {
    client_with(max_entries, per_entry, |_| {})
}

fn client_with(
    max_entries: usize,
    per_entry: usize,
    configure: impl FnOnce(&mut serde_json::Value),
) -> Client {
    let mut cfg = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"socks","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"xhttp","protocol":"vless","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},"security":{"type":"none"},
            "transport":{"type":"xhttp","settings":{"httpVersion":"h1","mode":"packet-up","path":"/x/",
                "host":"test.local","packetUp":{"maxEachPostBytes":3,"minPostsIntervalMs":0},
                "xmux":{"maxEntries":max_entries,"maxConnectionsPerEntry":per_entry,"scaleUpStreams":0,"maxRequests":20,"maxReuseTimes":0}}}}],
        "route":{"final":"xhttp"}
    });
    configure(&mut cfg["outbound"][0]["transport"]["settings"]);
    let plan = weneed_config_adapter::parse_native_config_json(&cfg.to_string()).unwrap();
    Client::prepare(plan.outbounds()[0].stream().unwrap()).unwrap()
}

fn address() -> SocketAddr {
    "127.0.0.1:443".parse().unwrap()
}

fn idle_post(entry: &Entry) -> tokio::io::DuplexStream {
    let (io, peer) = tokio::io::duplex(32);
    locked(&entry.state).idle_uploads.push(PostSocket {
        io: RawIo::TestStream(io),
        requests: Some(3),
        reusable_until: None,
        idle_since: TokioInstant::now(),
    });
    peer
}

#[tokio::test]
async fn queued_eof_before_handoff_discards_only_the_unused_post_socket() {
    let client = client(1, 2);
    let tasks = Arc::new(XhttpTcpTasks::new());
    let mut flow = client.reserve(address(), None, true, &tasks).expect("flow");
    flow.commit();
    let entry = Arc::clone(&flow.entry);
    drop(idle_post(&entry));
    let (next, mut alive) = tokio::io::duplex(4096);
    let mut checkout = entry.checkout(client.pool.xmux, async { Ok(RawIo::TestStream(next)) })
        .await.expect("new connection");
    let socket = checkout.socket.as_mut().expect("live POST");
    socket.io.write_all(b"x").await.expect("new socket");
    assert_eq!(alive.read_u8().await.expect("wire"), b'x');
    drop((checkout, flow));
    assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
}

#[tokio::test(start_paused = true)]
async fn an_idle_post_socket_cannot_end_an_active_packet_download() {
    use weneed_xhttp::xhttp_h1_server::{
        H1ServerConnectionEnd, H1ServerPolicy, H1ServerRequest, H1ServerResponse, serve_h1_connection,
    };
    let client = client(1, 2);
    let tasks = Arc::new(XhttpTcpTasks::new());
    let mut flow = client.reserve(address(), None, true, &tasks).expect("live GET");
    flow.commit();
    let entry = Arc::clone(&flow.entry);
    let (wire, other) = tokio::io::duplex(4096);
    let server = tokio::spawn(serve_h1_connection(
        other,
        Arc::new(|req: H1ServerRequest| async move {
            assert_eq!(req.body(), b"a");
            H1ServerResponse::new(200, Vec::new(), Vec::new(), false)
        }),
        CancellationToken::new(),
        CancellationToken::new(),
        H1ServerPolicy::default().with_application_lifetime().without_total_request_limit(),
    ));
    let first = entry.checkout(client.pool.xmux, async { Ok(RawIo::TestStream(wire)) })
        .await.expect("initial upload");
    finite_request(first, b'a').await;
    assert_eq!(locked(&entry.state).idle_uploads.len(), 1);
    let report = tokio::time::timeout(Duration::from_mins(3), server).await
        .expect("server idle deadline").expect("server task");
    assert_eq!(report.end(), H1ServerConnectionEnd::IdleTimeout);
    assert_eq!(locked(&entry.state).flows, 1);
    let (next, mut peer) = tokio::io::duplex(4096);
    let mut checkout = entry.checkout(client.pool.xmux, async { Ok(RawIo::TestStream(next)) })
        .await.expect("checkout after peer idle timeout");
    checkout.socket.as_mut().expect("new post").io.write_all(b"next").await.expect("write");
    let mut data = [0; 4];
    peer.read_exact(&mut data).await.expect("new peer");
    assert_eq!(&data, b"next");
    drop((checkout, flow));
    assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
}

#[tokio::test]
async fn renewal_shares_capacity_but_retires_previous_post_sockets() {
    let client = client_with(1, 4, |cfg| {
        cfg["xmux"]["maxReuseTimes"] = 1.into();
    });
    let tasks = Arc::new(XhttpTcpTasks::new());
    let mut first = client.reserve(address(), None, true, &tasks).expect("first");
    let entry = Arc::clone(&first.entry);
    assert!(client.reserve(address(), None, true, &tasks).is_err(), "tentative budget");
    first.commit();
    let (io, mut in_flight) = tokio::io::duplex(64);
    let busy = entry.checkout(client.pool.xmux, async { Ok(RawIo::TestStream(io)) })
        .await.expect("existing request");
    let mut idle = idle_post(&entry);
    assert!(client.reserve(address(), None, false, &tasks).is_err(), "no new admissions");
    let mut second = client.reserve(address(), None, true, &tasks).expect("rotation");
    assert!(Arc::ptr_eq(&entry, &second.entry));
    assert_eq!(locked(&entry.state).flows, 2);
    assert_eq!(locked(&entry.state).busy_uploads, 2);
    second.evicted.take().expect("old idle sockets").finish().await;
    busy.recycle();
    assert!(locked(&entry.state).idle_uploads.is_empty());
    let mut eof = [0];
    assert_eq!(idle.read(&mut eof).await.expect("retired idle socket"), 0);
    assert_eq!(in_flight.read(&mut eof).await.expect("old request completed"), 0);
    drop(first);
    assert_eq!(locked(&entry.state).flows, 1);
    drop(second);
    assert_eq!(locked(&entry.state).flows, 0);
    assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
}

#[tokio::test]
async fn only_the_last_uploader_retires_idle_posts_and_cancellation_releases_their_capacity() {
    for finish in [true, false] {
        let pool = client(1, 4);
        let tasks = Arc::new(XhttpTcpTasks::new());
        let mut first = pool.reserve(address(), None, true, &tasks).expect("first slot");
        let mut second = pool.reserve(address(), None, true, &tasks).expect("second slot");
        let entry = Arc::clone(&first.entry);
        assert!(Arc::ptr_eq(&entry, &second.entry));
        let mut first_peer = idle_post(&entry);
        let mut second_peer = idle_post(&entry);
        assert!(first.end_upload().is_none());
        assert_eq!(locked(&entry.state).idle_uploads.len(), 2);
        let retirement = second.end_upload().expect("last uploader takes both idle POSTs");
        assert!(first.end_upload().is_none() && second.end_upload().is_none());
        assert_eq!(locked(&entry.state).busy_uploads, 2);
        assert!(locked(&entry.state).idle_uploads.is_empty());
        if finish {
            retirement.finish().await;
        } else {
            drop(retirement);
        }
        assert_eq!(locked(&entry.state).busy_uploads, 0);
        assert_eq!(locked(&entry.state).flows, 2, "GET ownership is independent");
        drop((first, second));
        assert_eq!(locked(&entry.state).flows, 0);
        tokio::time::timeout(LOOPBACK_TIMEOUT, async {
            for peer in [&mut first_peer, &mut second_peer] {
                assert_eq!(peer.read(&mut [0]).await.expect("POST EOF"), 0);
            }
        }).await.expect("an idle POST remained open");
    }
}

#[tokio::test]
async fn cancelled_last_slot_hands_completed_posts_to_the_managed_task_set() {
    let pool = client(1, 4);
    let tasks = Arc::new(XhttpTcpTasks::new());
    let slot = pool.reserve(address(), None, true, &tasks).expect("reserve");
    let entry = Arc::clone(&slot.entry);
    let mut peer = idle_post(&entry);
    drop(slot);
    assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
    let counts = tasks.snapshot();
    assert_eq!((counts.started, counts.joined), (1, 1));
    assert_eq!(locked(&entry.state).busy_uploads, 0);
    assert_eq!(peer.read(&mut [0]).await.expect("POST EOF"), 0);
}

#[tokio::test]
async fn dropping_an_unused_upload_releases_its_socket_while_a_sibling_keeps_the_entry() {
    let client = client(1, 4);
    let tasks = Arc::new(XhttpTcpTasks::new());
    let sibling = client
        .reserve(address(), None, true, &tasks)
        .expect("reserve sibling flow");
    let slot = client
        .reserve(address(), None, true, &tasks)
        .expect("reserve H1 packet slot");
    assert!(Arc::ptr_eq(&slot.entry, &sibling.entry));
    let (wire, mut peer) = tokio::io::duplex(8);
    let prepared = client
        .prepare_upload(
            slot,
            Instant::now() + Duration::from_secs(1),
            &CancellationToken::new(),
            async { Ok(RawIo::TestStream(wire)) },
        )
        .await
        .unwrap();
    // Only the successful applicant owns this first physical connection until
    // its first POST: an unused deferred-TFO socket cannot become a warm idle one.
    assert_eq!(locked(&sibling.entry.state).busy_uploads, 1);
    assert!(locked(&sibling.entry.state).idle_uploads.is_empty());
    drop(prepared);
    assert_eq!(locked(&sibling.entry.state).busy_uploads, 0);
    assert!(locked(&sibling.entry.state).idle_uploads.is_empty());
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(locked(&sibling.entry.state).flows, 1);
    drop(sibling);
}

#[tokio::test]
async fn dropping_or_failing_a_pending_h1_write_keeps_its_prefix_and_never_replays() {
    for abandon in [false, true] {
        let client = client(1, 2);
        let (wire, mut peer) = tokio::io::duplex(1);
        let registry = Arc::new(XhttpTcpTasks::new());
        let slot = client
            .reserve(address(), None, true, &registry)
            .expect("reserve H1 packet slot");
        let unexpected = Arc::<AtomicUsize>::default();
        let dial_count = Arc::clone(&unexpected);
        let dial = Redial::new(
            &registry,
            Arc::new(move |_| {
                let dial_count = Arc::clone(&dial_count);
                Box::pin(async move {
                    dial_count.fetch_add(1, Ordering::Relaxed);
                    Err(failure(Kind::Internal))
                })
            }),
        );
        let cancel = CancellationToken::new();
        let prepared = client
            .prepare_upload(
                slot,
                Instant::now() + Duration::from_secs(1),
                &cancel,
                async { Ok(RawIo::TestStream(wire)) },
            )
            .await
            .unwrap();
        let stream = client
            .open(prepared, dial, async |_| {
                Ok(Box::new(tokio::io::empty()) as XhttpDownloadStream)
            })
            .await
            .unwrap();
        let facts = Arc::new(RawSessionFacts::new());
        let counters = Arc::<RawCounters>::default();
        let io = OwnedRawIo::new(
            RawIo::XhttpH1Packet(Box::new(stream)),
            Arc::clone(&facts),
            &counters,
        )
        .unwrap();
        let (reader, mut writer) = split_direct(io, Arc::clone(&facts), Arc::clone(&counters));
        let mut write = Box::pin(writer.write(b"abcdef"));
        poll_fn(|cx| {
            assert!(write.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let mut first = [0; 1];
        peer.read_exact(&mut first).await.unwrap();
        assert_eq!(first, [b'P']);
        if abandon {
            drop(write);
            drop(peer);
        } else {
            drop(peer);
            assert!(write.await.is_err());
        }
        let summary = facts.snapshot();
        assert_eq!(summary.payload_write_accepted_bytes, 0);
        // The native packet template capped this six-byte offer to three.
        assert_eq!(summary.payload_write_uncertain_bytes, Some(3));
        assert_eq!(summary.write_wait_abandoned_at.is_some(), abandon);
        assert!(writer.write(b"def").await.is_err());
        assert!(writer.finish_upload().await.is_err());
        assert_eq!(unexpected.load(Ordering::Acquire), 0);
        assert!(facts.cancellation.is_cancelled());
        drop((reader, writer));
        assert!(registry.shutdown(LOOPBACK_TIMEOUT).await);
        assert_eq!(counters.io.values().0, 0);
    }
}

async fn pending_once<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn finite_request(mut post: CheckedPost, byte: u8) {
    let socket = &mut post.socket.as_mut().unwrap().io;
    socket
        .write_all(b"POST /x HTTP/1.1\r\nHost: test.local\r\nContent-Length: 1\r\n\r\n")
        .await
        .unwrap();
    socket.write_all(&[byte]).await.unwrap();
    socket.flush().await.unwrap();
    post.finish("POST".into(), false, LOOPBACK_TIMEOUT)
        .await
        .unwrap();
}

#[tokio::test]
async fn timed_out_h1_checkout_preserves_fifo_and_reuses_one_real_post_socket() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    tokio::time::timeout(LOOPBACK_TIMEOUT, async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (wire, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(wire);
            let mut delivered = Vec::new();
            for _ in 0..3 {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, "POST /x HTTP/1.1\r\n");
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                delivered.push(reader.read_u8().await.unwrap());
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
            delivered
        });
        let client = client(1, 2);
        let tasks = Arc::new(XhttpTcpTasks::new());
        let slot = client
            .reserve(address, None, true, &tasks)
            .expect("reserve H1 packet slot");
        let entry = Arc::clone(&slot.entry);
        let xmux = client.pool.xmux;
        let holder = entry
            .checkout(xmux, async {
                Ok(RawIo::Plain(TcpStream::connect(address).await.unwrap()))
            })
            .await
            .unwrap();
        let no_dial = || async { panic!("queued POST opened a second physical socket") };
        let mut first = Box::pin(entry.checkout(xmux, no_dial()));
        pending_once(first.as_mut()).await;
        let mut expires = Box::pin(entry.checkout(xmux, no_dial()));
        pending_once(expires.as_mut()).await;
        let mut last = Box::pin(entry.checkout(xmux, no_dial()));
        pending_once(last.as_mut()).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), expires)
                .await
                .is_err()
        );
        assert_eq!(locked(&entry.state).busy_uploads, 1);
        finite_request(holder, b'a').await;
        // Poll the newest waiter first. The first surviving waiter owns the next turn.
        pending_once(last.as_mut()).await;
        finite_request(first.await.unwrap(), b'b').await;
        finite_request(last.await.unwrap(), b'c').await;
        assert_eq!(locked(&entry.state).idle_uploads.len(), 1);
        assert_eq!(locked(&entry.state).busy_uploads, 0);
        drop(slot);
        assert!(locked(&entry.state).idle_uploads.is_empty());
        assert_eq!(peer.await.unwrap(), b"abc");
    })
    .await
    .expect("queued H1 requests did not complete");
}

async fn send_seventh_packet(address: SocketAddr) -> String {
    let client = client_with(1, 2, |cfg| {
        cfg["path"] = "/xhttp/".into();
        cfg["padding"] = serde_json::json!({"bytes":1});
        cfg["packetUp"]["maxEachPostBytes"] = 32.into();
    });
    let tasks = Arc::new(XhttpTcpTasks::new());
    let slot = client
        .reserve(address, None, true, &tasks)
        .expect("reserve H1 packet slot");
    let entry = Arc::clone(&slot.entry);
    let deadline = Instant::now() + LOOPBACK_TIMEOUT;
    let cancel = CancellationToken::new();
    let prepared = client
        .prepare_upload(slot, deadline, &cancel, async {
            Ok(RawIo::Plain(
                tokio::net::TcpStream::connect(address).await.unwrap(),
            ))
        })
        .await
        .unwrap();
    let redial = Redial::new(
        &tasks,
        Arc::new(|_| Box::pin(async { panic!("unexpected packet redial") })),
    );
    let mut session = String::new();
    let mut io = client
        .open(prepared, redial, async |id| {
            session.push_str(id);
            Ok(Box::new(tokio::io::empty()) as XhttpDownloadStream)
        })
        .await
        .unwrap();
    // Seed the sequence used by the original standalone POST fixture.
    let SendState::Ready(sender) = &mut io.state else {
        panic!("packet sender not ready")
    };
    sender.sequence = 7;
    sender.first_packet = None;
    io.write_all(b"payload").await.unwrap();
    io.shutdown().await.unwrap();
    drop(io);
    assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
    assert_eq!(tasks.snapshot().started, tasks.snapshot().joined);
    let state = locked(&entry.state);
    assert_eq!(
        (state.flows, state.busy_uploads, state.idle_uploads.len()),
        (0, 0, 0)
    );
    session
}

#[tokio::test]
async fn native_h1_seventh_post_delivers_exact_payload_and_releases_the_router_session() {
    use weneed_xhttp::xhttp_h1_application_router::XhttpH1PacketApplicationRouter;
    use weneed_xhttp::xhttp_h1_server::{
        H1ServerEndpoint, H1ServerLifecycle, H1ServerPolicy, H1ServerRequest, H1ServerResponse,
    };
    let observations = Arc::new(Mutex::new(Vec::new()));
    let capture = Arc::clone(&observations);
    let server = H1ServerEndpoint::spawn(
        "127.0.0.1:0".parse().unwrap(),
        move |request: H1ServerRequest| {
            locked(&capture).push((request.head().target().to_owned(), request.body().to_vec()));
            async { H1ServerResponse::new(200, Vec::new(), Vec::new(), false) }
        },
        H1ServerPolicy::default(),
    )
    .unwrap();
    let session = send_seventh_packet(server.local_address()).await;
    {
        let requests = locked(&observations);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0]
                .0
                .split('?')
                .next()
                .unwrap()
                .trim_end_matches('/'),
            format!("/xhttp/{session}/7")
        );
        assert_eq!(requests[0].1, b"payload");
    }
    let report = tokio::task::spawn_blocking(move || server.shutdown().unwrap().snapshot())
        .await
        .unwrap();
    assert_eq!(report.lifecycle(), H1ServerLifecycle::Closed);
    assert_eq!(
        (
            report.accepted_connections(),
            report.completed_connections(),
            report.completed_requests()
        ),
        (1, 1, 1)
    );
    assert_eq!(
        (
            report.live_workers(),
            report.live_connections(),
            report.live_requests()
        ),
        (0, 0, 0)
    );

    let inbound = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"v","protocol":"vless","listen":{"address":"127.0.0.1","port":1080},
          "settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}]},
          "transport":{"type":"xhttp","settings":{"httpVersions":["h1"],"path":"/xhttp/","mode":"packet-up",
             "placement":{"uplinkData":{"in":"body"}},"padding":{"bytes":1},"limits":{"maxEachPostBytes":32,"maxBufferedPosts":2}}},
          "security":{"type":"none"}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let cfg = weneed_config_adapter::parse_native_config_json(&inbound.to_string()).unwrap();
    let plan = cfg.inbounds()[0].stream().unwrap().xhttp().unwrap();
    let router = XhttpH1PacketApplicationRouter::spawn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        plan,
        H1ServerPolicy::default(),
    )
    .unwrap();
    send_seventh_packet(router.local_address()).await;
    assert_eq!(router.session_count(), 1);
    let report = tokio::task::spawn_blocking(move || router.shutdown().unwrap())
        .await
        .unwrap();
    assert_eq!(report.live_sessions(), 0);
    assert_eq!(report.transport().snapshot().live_connections(), 0);
}

#[tokio::test]
async fn an_unsubmitted_h1_post_can_retry_without_resending_a_completed_sequence() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    tokio::time::timeout(LOOPBACK_TIMEOUT * 2, async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let mut delivered = Vec::new();
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut head = String::new();
                socket.read_line(&mut head).await.unwrap();
                loop {
                    let mut line = String::new();
                    assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut data = [0; 3];
                socket.read_exact(&mut data).await.unwrap();
                delivered.push((head, data));
                socket
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            delivered
        });
        let tasks = Arc::new(XhttpTcpTasks::new());
        let dials = Arc::<AtomicUsize>::default();
        let attempts = Arc::clone(&dials);
        let redial = Redial::new(
            &tasks,
            Arc::new(move |_| {
                let attempt = attempts.fetch_add(1, Ordering::AcqRel);
                Box::pin(async move {
                    if attempt == 0 {
                        return Err(failure(Kind::Io(io::ErrorKind::ConnectionRefused)));
                    }
                    Ok(RawIo::Plain(TcpStream::connect(address).await.unwrap()))
                })
            }),
        );
        let client = client(1, 2);
        let slot = client
            .reserve(address, None, true, &tasks)
            .expect("reserve H1 packet slot");
        let cancel = CancellationToken::new();
        let prepared = client
            .prepare_upload(
                slot,
                Instant::now() + LOOPBACK_TIMEOUT,
                &cancel,
                async { Ok(RawIo::Plain(TcpStream::connect(address).await.unwrap())) },
            )
            .await
            .unwrap();
        let mut session = String::new();
        let mut io = client
            .open(prepared, redial, async |id| {
                session.push_str(id);
                Ok(Box::new(tokio::io::empty()) as XhttpDownloadStream)
            })
            .await
            .unwrap();
        io.write_all(b"abc").await.unwrap();
        io.flush().await.unwrap();
        poll_fn(|cx| io.flights.drained(cx)).await.unwrap();
        io.write_all(b"def").await.unwrap();
        io.shutdown().await.unwrap();
        let records = peer.await.unwrap();
        for (seq, (head, data)) in records.iter().enumerate() {
            let path = head
                .split_whitespace()
                .nth(1)
                .unwrap()
                .split('?')
                .next()
                .unwrap()
                .trim_end_matches('/');
            assert_eq!(path, format!("/x/{session}/{seq}"));
            assert_eq!(data, if seq == 0 { b"abc" } else { b"def" });
        }
        assert_eq!(dials.load(Ordering::Acquire), 2);
        assert_eq!(io.flights.handoffs(), 2);
        drop(io);
        assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
    })
    .await
    .expect("standard H1 preflight retry stalled");
}

#[tokio::test]
async fn native_h1_preflight_backoff_obeys_cancel_deadline_and_attempt_limit_before_handoff() {
    enum Stop {
        Cancel,
        Deadline,
        Exhausted,
    }
    for stop in [Stop::Cancel, Stop::Deadline, Stop::Exhausted] {
        let client = client(1, 2);
        let tasks = Arc::new(XhttpTcpTasks::new());
        let attempts = Arc::<AtomicUsize>::default();
        let calls = Arc::clone(&attempts);
        let redial = Redial::new(
            &tasks,
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::AcqRel);
                Box::pin(async { Err(failure(Kind::Io(io::ErrorKind::WouldBlock))) })
            }),
        );
        let slot = client
            .reserve(address(), None, true, &tasks)
            .expect("reserve H1 packet slot");
        let entry = Arc::clone(&slot.entry);
        let (wire, mut peer) = tokio::io::duplex(16);
        let cancel = CancellationToken::new();
        let prepared = client
            .prepare_upload(
                slot,
                Instant::now() + Duration::from_secs(1),
                &cancel,
                async { Ok(RawIo::TestStream(wire)) },
            )
            .await
            .unwrap();
        let mut io = client
            .open(prepared, redial, async |_| {
                Ok(Box::new(tokio::io::empty()) as XhttpDownloadStream)
            })
            .await
            .unwrap();
        let SendState::Ready(sender) = &mut io.state else {
            panic!("expected a ready H1 sender")
        };
        drop(sender.first_post.take());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        match stop {
            Stop::Cancel => {
                let flights = Arc::clone(&io.flights);
                io.write_all(b"abc").await.unwrap();
                let mut flush = Box::pin(io.flush());
                pending_once(flush.as_mut()).await;
                assert_eq!(attempts.load(Ordering::Acquire), 1);
                flights.cancellation().cancel();
                poll_fn(|cx| match flush.as_mut().poll(cx) {
                    Poll::Ready(Err(error)) => {
                        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                        Poll::Ready(())
                    }
                    _ => panic!("cancellation waited for the preflight backoff"),
                })
                .await;
                assert_eq!(attempts.load(Ordering::Acquire), 1);
            }
            Stop::Deadline => {
                // Leave time to poll the initial dial but expire before its first retry.
                let backoff = PacketRetryPolicy::standard().preflight_retry_delay(1).unwrap();
                let error = sender
                    .checkout_post(TokioInstant::now() + backoff / 2)
                    .await
                    .err()
                    .unwrap();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert_eq!(attempts.load(Ordering::Acquire), 1);
                tasks.stop().cancel();
                let error = sender
                    .checkout_post(TokioInstant::now())
                    .await
                    .err()
                    .unwrap();
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert_eq!(attempts.load(Ordering::Acquire), 1);
            }
            Stop::Exhausted => {
                io.write_all(b"abc").await.unwrap();
                assert!(io.shutdown().await.is_err());
                assert!(io.write_all(b"late").await.is_err());
                assert_eq!(
                    attempts.load(Ordering::Acquire),
                    usize::from(PacketRetryPolicy::standard().max_attempts())
                );
            }
        }
        assert_eq!(io.flights.handoffs(), 0);
        drop(io);
        assert_eq!(locked(&entry.state).flows, 0);
        assert_eq!(locked(&entry.state).busy_uploads, 0);
        assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
    }
}

#[tokio::test]
async fn h1_expired_first_socket_is_released_before_redial_and_unused_flow_is_refunded() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    tokio::time::timeout(LOOPBACK_TIMEOUT * 2, async {
        let client = client_with(1, 2, |cfg| {
            cfg["xmux"]["maxReuseTimes"] = 1.into();
            cfg["xmux"]["maxReusableSecs"] = 1.into();
        });
        let tasks = Arc::new(XhttpTcpTasks::new());
        let unsubmitted = client
            .reserve(address(), None, true, &tasks)
            .expect("reserve unopened flow");
        let original = Arc::clone(&unsubmitted.entry);
        assert!(client.reserve(address(), None, true, &tasks).is_err());
        drop(unsubmitted);
        let slot = client
            .reserve(address(), None, true, &tasks)
            .expect("reserve H1 packet slot");
        assert!(Arc::ptr_eq(&original, &slot.entry));
        let (first, mut unused) = tokio::io::duplex(128);
        let cancel = CancellationToken::new();
        let ready = client
            .prepare_upload(
                slot,
                Instant::now() + LOOPBACK_TIMEOUT,
                &cancel,
                async { Ok(RawIo::TestStream(first)) },
            )
            .await
            .unwrap();
        let (next, peer) = tokio::io::duplex(8192);
        let next = Mutex::new(Some(next));
        let redial = Redial::new(
            &tasks,
            Arc::new(move |_| {
                let io = next.lock().unwrap().take().expect("unexpected extra dial");
                Box::pin(async move { Ok(RawIo::TestStream(io)) })
            }),
        );
        let mut stream = client
            .open(ready, redial, async |_| {
                Ok(Box::new(tokio::io::empty()) as XhttpDownloadStream)
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1050)).await;
        let peer = tokio::spawn(async move {
            let mut peer = BufReader::new(peer);
            let mut line = String::new();
            peer.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("POST /x/"));
            loop {
                line.clear();
                assert_ne!(peer.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let mut payload = [0; 3];
            peer.read_exact(&mut payload).await.unwrap();
            peer.get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            payload
        });
        stream.write_all(b"one").await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(unused.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(peer.await.unwrap(), *b"one");
        drop(stream);
        let fresh = client
            .reserve(address(), None, true, &tasks)
            .expect("reserve replacement slot");
        assert!(!Arc::ptr_eq(&fresh.entry, &original));
        drop(fresh);
        assert!(tasks.shutdown(LOOPBACK_TIMEOUT).await);
    })
    .await
    .expect("expired H1 socket held the last upload slot");
}
