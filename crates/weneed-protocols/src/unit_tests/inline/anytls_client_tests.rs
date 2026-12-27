// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{DuplexStream, ReadBuf};
use weneed_anytls_session::{DEFAULT_PADDING_SCHEME, default_authentication};

use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};

#[path = "anytls_first_borrow_tests.rs"]
mod first_borrow;

struct RecordingIo {
    inner: DuplexStream,
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    block_after: Option<usize>,
    calls: usize,
    blocked_attempts: Arc<AtomicUsize>,
}

impl AsyncRead for RecordingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for RecordingIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.block_after.is_some_and(|after| this.calls >= after) {
            this.blocked_attempts.fetch_add(1, Ordering::AcqRel);
            return Poll::Pending;
        }
        this.calls += 1;
        this.writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(input.to_vec());
        Pin::new(&mut this.inner).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct Fixture {
    client: AnyTlsClient,
    peers: mpsc::UnboundedReceiver<DuplexStream>,
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    blocked_attempts: Arc<AtomicUsize>,
}

fn fixture(
    block_after: Option<usize>,
    idle_check: Duration,
    idle_timeout: Duration,
    min_idle: usize,
) -> Fixture {
    let (send, peers) = mpsc::unbounded_channel();
    let writes = Arc::new(Mutex::new(Vec::new()));
    let blocked_attempts = Arc::new(AtomicUsize::new(0));
    let connector: AnyTlsConnector = {
        let writes = Arc::clone(&writes);
        let blocked_attempts = Arc::clone(&blocked_attempts);
        Arc::new(move |_, _, _, _| {
            let (client, peer) = tokio::io::duplex(1024 * 1024);
            let io = RecordingIo {
                inner: client,
                writes: Arc::clone(&writes),
                block_after,
                calls: 0,
                blocked_attempts: Arc::clone(&blocked_attempts),
            };
            send.send(peer).expect("fixture peer receiver");
            Box::pin(async move { Ok(AnyTlsConnection::new(Box::new(io), None, None)) })
        })
    };
    let client = AnyTlsClient::new(
        connector,
        Arc::new(RawCounters::default()),
        b"unit-test-password",
        idle_check,
        idle_timeout,
        min_idle,
    );
    if block_after.is_some() {
        // The IO gate counts writes. Eliminate random packet splitting in
        // this failure-injection fixture; normal fixtures keep defaults.
        client
            .inner
            .update_padding(PaddingScheme::parse(b"stop=1\n0=30-30").unwrap());
    }
    Fixture {
        client,
        peers,
        writes,
        blocked_attempts,
    }
}

async fn open(client: &AnyTlsClient) -> AnyTlsUploadReady {
    client
        .open(
            TargetAddress::domain("example.com", 443).unwrap(),
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .unwrap()
}

async fn read_frame(peer: &mut DuplexStream) -> (FrameHeader, Vec<u8>) {
    let mut raw = [0u8; FRAME_HEADER_LEN];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let header = FrameHeader::decode(&raw).unwrap();
    let mut payload = vec![0u8; usize::from(header.data_len)];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    (header, payload)
}

async fn read_until(
    peer: &mut DuplexStream,
    command: Command,
    sid: u32,
) -> (FrameHeader, Vec<u8>) {
    loop {
        let (header, payload) = read_frame(peer).await;
        if header.command == command && header.stream_id == sid {
            return (header, payload);
        }
    }
}

async fn drain_authentication_and_first_open(peer: &mut DuplexStream) {
    let mut authentication = [0u8; 34];
    peer.read_exact(&mut authentication).await.unwrap();
    let padding_len = usize::from(u16::from_be_bytes([authentication[32], authentication[33]]));
    let mut padding = vec![0u8; padding_len];
    peer.read_exact(&mut padding).await.unwrap();
    read_until(peer, Command::Psh, 1).await;
}

fn recorded_frames(mut bytes: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        assert!(bytes.len() >= FRAME_HEADER_LEN);
        let header = FrameHeader::decode(&bytes[..FRAME_HEADER_LEN]).unwrap();
        let end = FRAME_HEADER_LEN + usize::from(header.data_len);
        assert!(bytes.len() >= end);
        frames.push((header, bytes[FRAME_HEADER_LEN..end].to_vec()));
        bytes = &bytes[end..];
    }
    frames
}

fn test_client() -> (Fixture, Duration) {
    (
        fixture(None, Duration::from_hours(1), Duration::from_hours(1), 0),
        Duration::from_secs(2),
    )
}

#[tokio::test]
async fn authentication_and_first_session_packet_have_exact_boundaries() {
    let (fixture, _) = test_client();
    let Fixture {
        client,
        mut peers,
        writes,
        ..
    } = fixture;
    let ready = open(&client).await;
    let _peer = peers.recv().await.unwrap();
    let records = writes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(records.len() >= 2);
    assert_eq!(records[0], default_authentication(b"unit-test-password"));
    let frames = recorded_frames(&records[1..].concat());
    assert_eq!(frames[0].0.command, Command::Settings);
    let settings = Settings::decode(&frames[0].1).unwrap();
    assert_eq!(settings.version, 2);
    assert_eq!(settings.client, "");
    assert_eq!(frames[1].0.command, Command::Syn);
    assert_eq!(frames[1].0.stream_id, 1);
    assert_eq!(frames[2].0.command, Command::Psh);
    assert_eq!(frames[2].0.stream_id, 1);
    assert_eq!(
        TargetAddress::decode(&frames[2].1).unwrap(),
        TargetAddress::domain("example.com", 443).unwrap()
    );
    assert!(
        frames[3..]
            .iter()
            .all(|(header, _)| header.command == Command::Waste)
    );
    drop(ready);
    client.shutdown().await;
}

#[tokio::test]
async fn fragmented_coalesced_and_unknown_frames_keep_physical_sessions_independent() {
    let (fixture, _) = test_client();
    let Fixture {
        client,
        mut peers,
        writes,
        ..
    } = fixture;
    let mut first = open(&client).await;
    let mut second = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    let mut other = peers.recv().await.unwrap();
    let mut incoming = encode_frame(Command::Psh, 1, b"a").unwrap();
    incoming.extend_from_slice(&[200, 0, 0, 0, 0, 0, 3, 9, 8, 7]);
    incoming.extend_from_slice(&encode_frame(Command::Psh, 999, b"unowned").unwrap());
    incoming.extend_from_slice(&encode_frame(Command::Fin, 1, &[]).unwrap());
    for byte in incoming {
        peer.write_all(&[byte]).await.unwrap();
    }
    other
        .write_all(&encode_frame(Command::Psh, 1, b"bc").unwrap())
        .await
        .unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(first.reader.read(&mut buffer).await.unwrap(), 1);
    assert_eq!(&buffer[..1], b"a");
    assert_eq!(first.reader.read(&mut buffer).await.unwrap(), 0);
    assert_eq!(second.reader.read(&mut buffer).await.unwrap(), 2);
    assert_eq!(&buffer[..2], b"bc");
    let before = writes.lock().unwrap().len();
    first.writer.finish_upload().await.unwrap();
    first.writer.close_session().await.unwrap();
    first.writer.close_session().await.unwrap();
    assert_eq!(
        writes.lock().unwrap().len(),
        before,
        "received FIN is never answered by FIN"
    );
    assert_eq!(client.inner.latest_session(None).unwrap().seq(), 1);
    drop((first, second));
    client.shutdown().await;
}

#[tokio::test]
async fn v2_waits_for_synack_reports_errors_and_answers_heartbeats() {
    let (fixture, _) = test_client();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let mut first = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    let session = any_session(&client);
    peer.write_all(&encode_frame(Command::ServerSettings, 0, b"v=2").unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while session.peer_version.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    first.writer.close_session().await.unwrap();
    read_until(&mut peer, Command::Fin, 1).await;
    let next = client.clone();
    let mut second = tokio::spawn(async move { open(&next).await });
    read_until(&mut peer, Command::Syn, 2).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(40), &mut second)
            .await
            .is_err()
    );
    peer.write_all(&encode_frame(Command::SynAck, 2, &[]).unwrap())
        .await
        .unwrap();
    let mut second = second.await.unwrap();
    second.writer.write(b"ready").await.unwrap();
    second.writer.close_session().await.unwrap();
    read_until(&mut peer, Command::Fin, 2).await;
    let next = client.clone();
    let third = tokio::spawn(async move {
        next.open(
            TargetAddress::domain("denied.example", 80).unwrap(),
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
    });
    read_until(&mut peer, Command::Syn, 3).await;
    peer.write_all(&encode_frame(Command::SynAck, 3, b"denied").unwrap())
        .await
        .unwrap();
    let Err(failure) = third.await.unwrap() else {
        panic!("SYNACK must fail")
    };
    assert_eq!(failure.kind, Kind::Io(io::ErrorKind::ConnectionRefused));
    read_until(&mut peer, Command::Fin, 3).await;
    peer.write_all(&encode_frame(Command::HeartRequest, 77, &[]).unwrap())
        .await
        .unwrap();
    assert_eq!(
        read_until(&mut peer, Command::HeartResponse, 77)
            .await
            .0
            .stream_id,
        77
    );
    assert!(!session.is_closed());
    drop((first, second));
    client.shutdown().await;
}

#[tokio::test]
async fn padding_update_is_shared_by_later_physical_sessions() {
    let (fixture, _) = test_client();
    let Fixture {
        client,
        mut peers,
        writes,
        ..
    } = fixture;
    let first = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    let raw = b"stop=2\n0=30-30\n1=20-20";
    peer.write_all(&encode_frame(Command::UpdatePaddingScheme, 0, raw).unwrap())
        .await
        .unwrap();
    let expected = PaddingScheme::parse(raw).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while client.inner.scheme().md5() != expected.md5() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let session = any_session(&client);
    session.poison(Phase::Shutdown, Kind::Cancelled);
    session.join().await;
    drop((first, peer));

    let before = writes.lock().unwrap().len();
    let second = open(&client).await;
    let _peer = peers.recv().await.unwrap();
    let records = writes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let first_packet = records[before + 1..].concat();
    let frames = recorded_frames(&first_packet);
    let settings = Settings::decode(&frames[0].1).unwrap();
    assert_eq!(settings.padding_md5, expected.md5_hex());
    drop(second);
    client.shutdown().await;
}

#[tokio::test]
async fn abandoned_physical_write_does_not_poison_another_session() {
    let gated = fixture(Some(2), Duration::from_hours(1), Duration::from_hours(1), 0);
    let Fixture {
        client,
        mut peers,
        blocked_attempts,
        ..
    } = gated;
    let mut first = open(&client).await;
    let mut second = open(&client).await;
    let _peer = peers.recv().await.unwrap();
    let mut other = peers.recv().await.unwrap();
    let session = any_session(&client);
    let mut waiting = Box::pin(first.writer.write(b"must-not-replay"));
    tokio::time::timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            if blocked_attempts.load(Ordering::Acquire) > 0 {
                return Poll::Ready(());
            }
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Pending
        }),
    )
    .await
    .unwrap();
    drop(waiting);
    tokio::time::timeout(Duration::from_secs(1), session.closed.cancelled())
        .await
        .unwrap();
    assert_eq!(
        first.writer.write(b"replay").await.unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    other
        .write_all(&encode_frame(Command::Psh, 1, b"ok").unwrap())
        .await
        .unwrap();
    let mut buffer = [0u8; 4];
    assert_eq!(second.reader.read(&mut buffer).await.unwrap(), 2);
    assert_eq!(&buffer[..2], b"ok");
    drop((first, second));
    client.shutdown().await;
}

#[tokio::test]
async fn unpooled_session_closes_at_the_last_release_in_both_fin_orders() {
    for remote_first in [false, true] {
        let (mut fx, _) = test_client();
        Arc::get_mut(&mut fx.client.inner)
            .expect("unique fixture")
            .pool_enabled = false;
        let mut stream = open(&fx.client).await;
        let mut peer = fx.peers.recv().await.expect("unpooled peer");
        drain_authentication_and_first_open(&mut peer).await;
        let session = any_session(&fx.client);
        if remote_first {
            peer.write_all(&encode_frame(Command::Fin, 1, &[]).expect("FIN frame"))
                .await
                .expect("peer FIN");
            let mut byte = [0; 1];
            assert_eq!(stream.reader.read(&mut byte).await.expect("peer EOF"), 0);
            assert!(!session.is_closed(), "caller has not returned its borrow");
        }
        stream.writer.close_session().await.expect("release writer");
        if !remote_first {
            read_until(&mut peer, Command::Fin, 1).await;
        }
        // The sweeper is an hour away. Closure must be committed before
        // returning to the caller, regardless of the executor's scheduling.
        let retired = session.is_closed();
        if retired {
            tokio::time::timeout(Duration::from_secs(30), session.join())
                .await
                .expect("join physical owner");
        }
        let snapshot = fx.client.observer().snapshot(0).expect("pool snapshot");
        fx.client.shutdown().await;
        assert!(
            retired,
            "unpooled session waited for sweep, remote_first={remote_first}: {snapshot:?}"
        );
        assert_eq!(snapshot.sessions, [] as [AnyTlsSessionSnapshot; 0]);
        assert_eq!(
            (snapshot.physical_started, snapshot.physical_io_joined),
            (1, 1)
        );
        assert_eq!((snapshot.task_panics, snapshot.task_cancellations), (0, 0));
    }
}

#[tokio::test]
async fn returning_a_borrow_enforces_the_idle_pool_limit() {
    let (mut fx, _) = test_client();
    Arc::get_mut(&mut fx.client.inner)
        .expect("unique fixture")
        .max_idle = Some(1);
    let mut first = open(&fx.client).await;
    let mut first_peer = fx.peers.recv().await.expect("first peer");
    drain_authentication_and_first_open(&mut first_peer).await;
    let older = any_session(&fx.client);
    let mut second = open(&fx.client).await;
    let mut second_peer = fx.peers.recv().await.expect("second peer");
    drain_authentication_and_first_open(&mut second_peer).await;
    first.writer.close_session().await.expect("first return");
    assert!(older.admits_new(None));
    second.writer.close_session().await.expect("second return");
    let evicted = older.is_closed();
    let retained = fx
        .client
        .inner
        .latest_session(None)
        .expect("newer idle session");
    let mut third = open(&fx.client).await;
    assert_eq!(third.writer.session_id(), Some("anytls-2-2"));
    assert!(fx.peers.try_recv().is_err(), "reuse the remaining session");
    assert!(!retained.is_closed());
    third.writer.close_session().await.expect("third return");
    fx.client.shutdown().await;
    assert!(evicted, "excess idle session survived both returns");
}

#[tokio::test]
async fn expired_newer_idle_session_does_not_consume_the_idle_pool_limit() {
    let mut fx = fixture(None, Duration::from_hours(1), Duration::from_hours(1), 0);
    Arc::get_mut(&mut fx.client.inner)
        .expect("unique fixture")
        .max_idle = Some(1);
    let mut first = open(&fx.client).await;
    let mut first_peer = fx.peers.recv().await.expect("first peer");
    drain_authentication_and_first_open(&mut first_peer).await;
    let older = any_session(&fx.client);
    let mut second = open(&fx.client).await;
    let mut second_peer = fx.peers.recv().await.expect("second peer");
    drain_authentication_and_first_open(&mut second_peer).await;
    second.writer.close_session().await.expect("second return");
    let newer = fx
        .client
        .inner
        .latest_session(None)
        .expect("newer idle session");
    assert_ne!(newer.seq(), older.seq(), "second open used a new session");
    // A missing idle timestamp is treated as expired, which deterministically ages
    // the newer session past the idle timeout without relying on wall-clock sleeps.
    newer.state().idle_since = None;
    first.writer.close_session().await.expect("first return");
    let newer_closed = newer.is_closed();
    let older_closed = older.is_closed();
    let older_admits = older.admits_new(None);
    fx.client.shutdown().await;
    assert!(newer_closed, "expired idle session survived the sweep");
    assert!(
        !older_closed && older_admits,
        "fresh idle session was evicted because an expired session consumed maxIdle"
    );
}

#[tokio::test]
async fn pool_reuses_idle_session_and_expires_only_when_unreserved() {
    let mut expiring = fixture(None, Duration::from_millis(15), Duration::ZERO, 0);
    let mut first = open(&expiring.client).await;
    let _peer = expiring.peers.recv().await.unwrap();
    first.writer.close_session().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while expiring.client.inner.latest_session(None).is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let second = open(&expiring.client).await;
    assert_eq!(second.writer.session_id(), Some("anytls-2-1"));
    drop((first, second));
    expiring.client.shutdown().await;

    let mut reserved = fixture(None, Duration::from_millis(10), Duration::ZERO, 1);
    let mut stream = open(&reserved.client).await;
    let _peer = reserved.peers.recv().await.unwrap();
    stream.writer.close_session().await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(reserved.client.inner.latest_session(None).is_some());
    drop(stream);
    reserved.client.shutdown().await;
}

#[tokio::test]
async fn retired_owner_abort_does_not_cancel_reused_session() {
    let (fixture, _) = test_client();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let mut first = open(&client).await;
    let observer = client.observer();
    let mut peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    let session = any_session(&client);
    peer.write_all(&encode_frame(Command::Fin, 1, &[]).unwrap())
        .await
        .unwrap();
    let mut buffer = [0u8; 4];
    assert_eq!(first.reader.read(&mut buffer).await.unwrap(), 0);
    assert!(
        !session.admits_new(None),
        "the original caller still owns the borrow"
    );
    first.writer.close_session().await.unwrap();
    assert_eq!(observer.snapshot(8).unwrap().sessions[0].stream_id, None);
    let mut second = open(&client).await;
    assert_eq!(second.writer.session_id(), Some("anytls-1-2"));
    assert!(
        peers.try_recv().is_err(),
        "the idle physical connection is reused"
    );
    first.writer.abort_session();
    assert!(!session.is_closed());
    second.writer.write(b"next").await.unwrap();
    peer.write_all(&encode_frame(Command::Psh, 2, b"ok").unwrap())
        .await
        .unwrap();
    assert_eq!(second.reader.read(&mut buffer).await.unwrap(), 2);
    assert_eq!(&buffer[..2], b"ok");
    {
        let active = observer.snapshot(8).unwrap();
        assert_eq!(active.outbound_index, 8);
        assert_eq!(active.physical_started, 1);
        assert_eq!(active.physical_io_joined, 0);
        assert_eq!(active.sessions[0].session_id, 1);
        assert_eq!(active.sessions[0].stream_id, Some(2));
    }
    drop((first, second));
    client.shutdown().await;
    {
        let stopped = observer.snapshot(8).unwrap();
        assert_eq!(stopped.sessions, [] as [AnyTlsSessionSnapshot; 0]);
        assert_eq!(stopped.physical_io_joined, stopped.physical_started);
        assert_eq!((stopped.task_panics, stopped.task_cancellations), (0, 0));
        assert!(!stopped.idle_worker_running);
        drop(client);
        assert!(observer.snapshot(8).is_none());
    }
}

#[tokio::test]
async fn alert_closes_its_session_without_per_stream_fin_or_cross_flow_failure() {
    let (fixture, _) = test_client();
    let Fixture {
        client,
        mut peers,
        writes,
        ..
    } = fixture;
    let mut first = open(&client).await;
    let mut second = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    let mut other = peers.recv().await.unwrap();
    let before = writes.lock().unwrap().len();
    let alert = encode_frame(Command::Alert, 0, b"closed").unwrap();
    peer.write_all(&alert[..3]).await.unwrap();
    peer.write_all(&alert[3..]).await.unwrap();
    let mut buffer = [0u8; 4];
    assert!(first.reader.read(&mut buffer).await.is_err());
    other
        .write_all(&encode_frame(Command::Psh, 1, b"ok").unwrap())
        .await
        .unwrap();
    assert_eq!(second.reader.read(&mut buffer).await.unwrap(), 2);
    client.shutdown().await;
    assert_eq!(writes.lock().unwrap().len(), before);
}

fn any_session(client: &AnyTlsClient) -> Arc<AnyTlsSessionInner> {
    client
        .inner
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .values()
        .next()
        .cloned()
        .expect("first published session")
}

fn network_snapshot(
    sequence: u64,
    default: u64,
    resolver_view: u64,
) -> crate::NetworkSourceSnapshot {
    crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(crate::PathId(default)),
        paths: vec![
            crate::NetworkPath::new(
                crate::PathId(1),
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            ),
            crate::NetworkPath::new(
                crate::PathId(2),
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2))),
            ),
        ],
        resolver_view,
    }
}

fn scoped_fixture() -> (Fixture, crate::NetworkAuthority) {
    let authority = crate::NetworkAuthority::from_snapshot(network_snapshot(1, 1, 1)).unwrap();
    let (send, peers) = mpsc::unbounded_channel();
    let writes = Arc::new(Mutex::new(Vec::new()));
    let blocked_attempts = Arc::new(AtomicUsize::new(0));
    let connector: AnyTlsConnector = {
        let authority = authority.clone();
        let writes = Arc::clone(&writes);
        let blocked_attempts = Arc::clone(&blocked_attempts);
        Arc::new(move |_, _, _, _| {
            let lease = authority
                .commit_candidate(authority.begin_candidate().unwrap())
                .unwrap();
            authority.publish_candidate(&lease).unwrap();
            let (client, peer) = tokio::io::duplex(1024 * 1024);
            let io = RecordingIo {
                inner: client,
                writes: Arc::clone(&writes),
                block_after: None,
                calls: 0,
                blocked_attempts: Arc::clone(&blocked_attempts),
            };
            send.send(peer).expect("scoped fixture peer receiver");
            let authority = authority.clone();
            Box::pin(async move {
                Ok(AnyTlsConnection::new_with_network(
                    Box::new(io),
                    None,
                    authority,
                    lease,
                ))
            })
        })
    };
    let client = AnyTlsClient::new(
        connector,
        Arc::new(RawCounters::default()),
        b"unit-test-password",
        Duration::from_hours(1),
        Duration::from_hours(1),
        0,
    );
    (
        Fixture {
            client,
            peers,
            writes,
            blocked_attempts,
        },
        authority,
    )
}

async fn open_scoped(client: &AnyTlsClient, scope: crate::ResolverScope) -> AnyTlsUploadReady {
    client
        .open(
            TargetAddress::domain("example.com", 443).unwrap(),
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            Some(scope),
        )
        .await
        .unwrap()
}

async fn review_anytls_quiet_peer_path_loss(last_read: bool) {
    use crate::vless_raw_io::{EstablishmentAdmission, OwnedRawIo, RawIo};
    let authority = crate::NetworkAuthority::from_snapshot(network_snapshot(1, 1, 1)).unwrap();
    let (send, mut peers) = mpsc::unbounded_channel();
    let counters = Arc::new(RawCounters::default());
    let connector: AnyTlsConnector = {
        let auth = authority.clone();
        let counts = Arc::clone(&counters);
        Arc::new(move |_, _, facts, scope| {
            let auth = auth.clone();
            let counts = Arc::clone(&counts);
            let (memory, peer) = tokio::io::duplex(65536);
            send.send(peer).unwrap();
            Box::pin(async move {
                let lease = auth
                    .commit_candidate(auth.begin_candidate().unwrap())
                    .unwrap();
                auth.publish_candidate(&lease).unwrap();
                let admission =
                    EstablishmentAdmission::new(auth.clone(), scope, Some(lease.clone()), true);
                let io = RawIo::with_network_lease(RawIo::TestStream(memory), lease.clone());
                let owned = OwnedRawIo::new(io, facts, &counts)
                    .unwrap()
                    .with_establishment_admission(admission.clone());
                Ok(AnyTlsConnection::new_with_network(
                    Box::new(owned),
                    Some(admission),
                    auth,
                    lease,
                ))
            })
        })
    };
    let client = AnyTlsClient::new(
        connector,
        counters,
        b"review-test",
        Duration::from_hours(1),
        Duration::from_hours(1),
        0,
    );
    let mut app = open_scoped(&client, authority.resolver_scope()).await;
    let mut peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(app.writer.write(b"x").await.unwrap(), 1);
    if last_read {
        peer.write_all(&encode_frame(Command::Psh, 1, b"r").unwrap())
            .await
            .unwrap();
        let mut data = [0u8; 1];
        assert_eq!(app.reader.read(&mut data).await.unwrap(), 1);
        assert_eq!(data, *b"r");
    }
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let lease_id = any_session(&client).network_lease_id.unwrap();
    let mut lost = network_snapshot(2, 2, 2);
    lost.paths.remove(0);
    authority.apply_snapshot(lost).unwrap();
    let wait_for_join = || async {
        while !client.inner.sessions.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let autonomous = tokio::time::timeout(Duration::from_secs(2), wait_for_join())
        .await
        .is_ok();
    let events = authority.network_causal_events(0, 256);
    let signal = events
        .events
        .iter()
        .find(|e| {
            e.kind == weneed_platform_net::network_causal::NetworkCausalEventKind::CancellationSignalled
                && e.lease_id == Some(lease_id)
                && e.first_effective == Some(true)
        })
        .unwrap();
    let observed = events.events.iter().any(|e| {
        e.kind == weneed_platform_net::network_causal::NetworkCausalEventKind::OwnerCancellationObserved
            && e.lease_id == Some(lease_id)
            && e.related_event == Some(signal.event_sequence)
    });
    drop(app);
    client.shutdown().await;
    assert!(
        observed,
        "the original owner must consume its own cancellation signal"
    );
    assert_eq!(authority.snapshot().active_leases, 0);
    assert!(
        autonomous,
        "idle peer must not supply another byte to retire the revoked active AnyTLS session"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn anytls_quiet_peer_path_loss() {
    review_anytls_quiet_peer_path_loss(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn anytls_reader_last_control() {
    review_anytls_quiet_peer_path_loss(true).await;
}

#[tokio::test]
async fn stale_session_admits_no_new_stream_but_keeps_existing_stream_alive() {
    let (fixture, authority) = scoped_fixture();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let initial_scope = authority.resolver_scope();
    let mut first = open_scoped(&client, initial_scope).await;
    let _first_peer = peers.recv().await.unwrap();
    let old_session = any_session(&client);
    let old_lease = old_session.network.test_lease().expect("live session lease");
    authority.apply_snapshot(network_snapshot(2, 2, 2)).unwrap();
    let current_scope = authority.resolver_scope();
    assert_ne!(current_scope, initial_scope);
    assert!(!old_lease.is_cancelled());

    let gate = old_session
        .open(
            TargetAddress::domain("stale.example", 80).unwrap(),
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            Some(initial_scope),
        )
        .await;
    assert!(matches!(gate, Err(SessionOpenError::ScopeMismatch)));
    assert!(!old_session.is_closed());
    first.writer.write(b"existing-stream").await.unwrap();

    let second = open_scoped(&client, current_scope).await;
    let _second_peer = peers.recv().await.unwrap();
    assert_eq!(second.writer.session_id(), Some("anytls-2-1"));
    assert!(!old_session.is_closed());
    assert!(!old_session.admits_new(Some(current_scope)));
    drop((first, second));
    client.shutdown().await;
}

fn fill_inbox(session: &AnyTlsSessionInner) {
    let inbox = session.inbound(1).expect("active inbox");
    for _ in 0..INBOUND_CAPACITY {
        inbox.try_send(vec![1]).expect("fill the bounded inbox");
    }
    assert_eq!(inbox.capacity(), 0);
}

async fn deliver_overflow(session: &Arc<AnyTlsSessionInner>) -> Result<(), VlessRawFailure> {
    let header = FrameHeader {
        command: Command::Psh,
        stream_id: 1,
        data_len: 1,
    };
    dispatch_frame(session, header, vec![2]).await
}

#[tokio::test(start_paused = true)]
async fn transient_inbox_pressure_delivers_the_decoded_frame_in_order() {
    let (fixture, _) = test_client();
    let Fixture { client, mut peers, .. } = fixture;
    let mut stream = open(&client).await;
    let mut peer = peers.recv().await.expect("physical connection");
    drain_authentication_and_first_open(&mut peer).await;
    let session = any_session(&client);
    fill_inbox(&session);
    let mut delivery = std::pin::pin!(deliver_overflow(&session));
    std::future::poll_fn(|cx| {
        assert!(delivery.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(session.slot_count(), 1);

    let mut byte = [0];
    assert_eq!(stream.reader.read(&mut byte).await.expect("release one slot"), 1);
    assert_eq!(byte, [1]);
    tokio::time::timeout(Duration::from_secs(30), delivery)
        .await
        .expect("delivery wakes after capacity is returned")
        .expect("deliver the deferred frame");
    assert_eq!(session.slot_count(), 1);
    for _ in 1..INBOUND_CAPACITY {
        assert_eq!(stream.reader.read(&mut byte).await.expect("queued data"), 1);
        assert_eq!(byte, [1]);
    }
    assert_eq!(stream.reader.read(&mut byte).await.expect("deferred data"), 1);
    assert_eq!(byte, [2]);
    let fin = encode_frame(Command::Fin, 1, &[]).expect("peer FIN");
    peer.write_all(&fin).await.expect("end stream");
    assert_eq!(stream.reader.read(&mut byte).await.expect("clean EOF"), 0);
    drop(stream);
    client.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn retiring_a_full_inbox_wakes_delivery_without_waiting_for_the_stall_timer() {
    for stop_session in [false, true] {
        let (fixture, _) = test_client();
        let Fixture { client, mut peers, .. } = fixture;
        let stream = open(&client).await;
        let mut peer = peers.recv().await.expect("physical connection");
        drain_authentication_and_first_open(&mut peer).await;
        let session = any_session(&client);
        fill_inbox(&session);
        let mut delivery = std::pin::pin!(deliver_overflow(&session));
        std::future::poll_fn(|cx| {
            assert!(delivery.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // Keep the receiver alive and full: only explicit retirement can
        // wake the parked delivery here. Neither branch should add a FIN.
        if stop_session {
            session.poison(Phase::Shutdown, Kind::Cancelled);
        } else {
            session.remove_stream(1, true, None);
        }
        std::future::poll_fn(|cx| {
            assert!(matches!(delivery.as_mut().poll(cx), Poll::Ready(Ok(()))));
            Poll::Ready(())
        })
        .await;
        assert_eq!(session.controls.capacity(), CONTROL_CAPACITY);
        drop(stream);
        client.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn slow_inbound_flow_keeps_other_session_and_heartbeat_live() {
    let (fixture, _) = test_client();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let mut first = open(&client).await;
    let mut second = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    let mut other = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    let session = any_session(&client);
    let mut incoming = Vec::new();
    for _ in 0..=INBOUND_CAPACITY {
        incoming.extend_from_slice(&encode_frame(Command::Psh, 1, b"x").unwrap());
    }
    incoming.extend_from_slice(&encode_frame(Command::HeartRequest, 99, &[]).unwrap());
    let control = session.stream_control(1).expect("live first stream");
    peer.write_all(&incoming).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), control.terminated())
        .await
        .expect("permanently full inbox must be retired");
    read_until(&mut peer, Command::Fin, 1).await;
    read_until(&mut peer, Command::HeartResponse, 99).await;
    other
        .write_all(&encode_frame(Command::Psh, 1, b"ok").unwrap())
        .await
        .unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(second.reader.read(&mut buffer).await.unwrap(), 2);
    assert_eq!(&buffer[..2], b"ok");
    for _ in 0..INBOUND_CAPACITY {
        assert_eq!(first.reader.read(&mut buffer).await.unwrap(), 1);
    }
    assert_eq!(
        first.reader.read(&mut buffer).await.unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!session.is_closed());
    assert_eq!(session.active_count(), 0);
    assert_eq!(session.slot_count(), 0);
    drop((first, second));
    client.shutdown().await;
}

#[path = "anytls_fin_tests.rs"]
mod fin;

#[tokio::test]
async fn dropping_writer_releases_slot_and_queues_exactly_one_fin() {
    let (fixture, _) = test_client();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let ready = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    let session = any_session(&client);
    assert_eq!(session.active_count(), 1);
    assert_eq!(session.slot_count(), 1);
    let mut reader = ready.reader;
    drop(ready.writer);
    assert_eq!(session.active_count(), 0);
    assert_eq!(session.slot_count(), 0);
    read_until(&mut peer, Command::Fin, 1).await;
    let mut buffer = [0u8; 1];
    assert_eq!(
        reader.read(&mut buffer).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    drop(reader);
    client.shutdown().await;
}

#[tokio::test]
async fn synack_error_queues_fin_for_waiting_and_established_streams() {
    let (fixture, _) = test_client();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let mut first = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    let session = any_session(&client);
    peer.write_all(&encode_frame(Command::ServerSettings, 0, b"v=2").unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while session.peer_version.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    first.writer.close_session().await.unwrap();
    read_until(&mut peer, Command::Fin, 1).await;
    let next = client.clone();
    let second = tokio::spawn(async move { open(&next).await });
    read_until(&mut peer, Command::Syn, 2).await;
    peer.write_all(&encode_frame(Command::SynAck, 2, &[]).unwrap())
        .await
        .unwrap();
    let mut second = second.await.unwrap();
    peer.write_all(&encode_frame(Command::SynAck, 2, b"reset").unwrap())
        .await
        .unwrap();
    let mut buffer = [0u8; 1];
    assert_eq!(
        second.reader.read(&mut buffer).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
    read_until(&mut peer, Command::Fin, 2).await;
    second.writer.close_session().await.unwrap();
    let next = client.clone();
    let third = tokio::spawn(async move {
        next.open(
            TargetAddress::domain("denied.example", 80).unwrap(),
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
    });
    read_until(&mut peer, Command::Syn, 3).await;
    peer.write_all(&encode_frame(Command::SynAck, 3, b"denied").unwrap())
        .await
        .unwrap();
    assert!(third.await.unwrap().is_err());
    read_until(&mut peer, Command::Fin, 3).await;
    assert!(!session.is_closed());
    drop((first, second));
    client.shutdown().await;
}

#[tokio::test]
async fn open_and_idle_cleanup_never_publish_a_retired_ready_stream() {
    let fixture = fixture(None, Duration::from_hours(1), Duration::ZERO, 0);
    let client = fixture.client.clone();
    for _ in 0..16 {
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let open_client = client.clone();
        let open_barrier = Arc::clone(&barrier);
        let opening = tokio::spawn(async move {
            open_barrier.wait().await;
            open_client
                .open(
                    TargetAddress::domain("race.example", 443).unwrap(),
                    Instant::now() + Duration::from_secs(5),
                    &CancellationToken::new(),
                    Arc::new(RawSessionFacts::new()),
                    None,
                )
                .await
        });
        let cleanup_client = client.clone();
        let cleanup_barrier = Arc::clone(&barrier);
        let cleanup = tokio::spawn(async move {
            cleanup_barrier.wait().await;
            cleanup_client.inner.cleanup_idle();
        });
        barrier.wait().await;
        let ready = opening.await.unwrap().unwrap();
        cleanup.await.unwrap();
        let session = any_session(&client);
        assert!(!session.is_closed());
        assert_eq!(session.active_count(), 1);
        assert_eq!(session.slot_count(), 1);
        drop(ready);
        assert_eq!(session.active_count(), 0);
        assert_eq!(session.slot_count(), 0);
    }
    client.shutdown().await;
}

// Join the idle worker independently before testing pending shutdown. Its
// own lifetime ticket must not mask a missing connection or supervisor ticket.
async fn assert_shutdown_waits(
    client: &AnyTlsClient,
    release: &tokio::sync::Notify,
    authority: &crate::NetworkAuthority,
) {
    let idle = client.inner.idle_task.lock().expect("idle task slot").take()
        .expect("opening a stream starts the idle worker");
    let first = client.shutdown();
    let second = client.shutdown();
    tokio::pin!(first, second);
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        assert!(client.inner.closing.is_cancelled());
        Poll::Ready(())
    })
    .await;
    tokio::time::timeout(Duration::from_secs(15), idle)
        .await
        .expect("idle worker must observe shutdown")
        .expect("idle worker must exit normally");
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        assert!(second.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(authority.snapshot().active_leases, 1);
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(
            async {
                first.await;
                assert_eq!(authority.snapshot().active_leases, 0);
            },
            async {
                second.await;
                assert_eq!(authority.snapshot().active_leases, 0);
            }
        );
    })
    .await
    .expect("both shutdown callers must finish after release");
    assert_eq!(
        client.inner.next_session.load(Ordering::Acquire),
        client.inner.physical_io_joined.load(Ordering::Acquire)
    );
}

#[tokio::test]
async fn removed_session_releases_its_lease_before_shutdown_even_with_retained_streams() {
    let (mut fixture, authority) = scoped_fixture();
    let client = &fixture.client;
    let scope = authority.resolver_scope();
    let stream = open_scoped(client, scope).await;
    let peer = fixture.peers.recv().await.expect("physical peer");
    let session = any_session(client);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *client.inner.retiring_probe.lock().expect("retirement gate") =
        Some((Arc::clone(&entered), Arc::clone(&release)));
    drop(peer);
    tokio::time::timeout(Duration::from_secs(15), entered.notified())
        .await
        .expect("supervisor must reach retirement gate after peer EOF");
    assert!(client.inner.sessions.lock().expect("session map").is_empty());
    assert_eq!(authority.snapshot().active_leases, 1);
    assert_shutdown_waits(client, &release, &authority).await;
    assert_eq!(
        session.with_scope(Some(scope), || ()),
        Err(crate::NetworkAdmissionError::Stopped)
    );
    assert_eq!(session.snapshot().scope, Some(scope));
    drop(stream);
}

#[tokio::test]
async fn shutdown_releases_active_lease_without_waiting_for_stream_drop() {
    let (fixture, authority) = scoped_fixture();
    let client = &fixture.client;
    let stream = open_scoped(client, authority.resolver_scope()).await;
    let session = any_session(client);
    assert_eq!(authority.snapshot().active_leases, 1);
    tokio::time::timeout(Duration::from_secs(15), client.shutdown())
        .await
        .expect("logical stream must not pin the physical connection");
    assert_eq!(authority.snapshot().active_leases, 0);
    assert_eq!(session.with_scope(None, || ()), Err(crate::NetworkAdmissionError::Stopped));
    assert_eq!(client.inner.physical_io_joined.load(Ordering::Acquire), 1);
    drop(stream);
}

#[tokio::test]
async fn connection_finishing_after_shutdown_snapshot_is_not_published() {
    let (fixture, authority) = scoped_fixture();
    let client = fixture.client.clone();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *client
        .inner
        .publish_probe
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((Arc::clone(&entered), Arc::clone(&release)));
    let opening_client = client.clone();
    let opening = tokio::spawn(async move {
        opening_client
            .open(
                TargetAddress::domain("late.example", 443).unwrap(),
                Instant::now() + Duration::from_secs(5),
                &CancellationToken::new(),
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(15), entered.notified())
        .await
        .expect("authentication reached publication barrier");
    assert_eq!(authority.snapshot().active_leases, 1);
    assert_shutdown_waits(&client, &release, &authority).await;
    let Err(failure) = opening.await.expect("join pending open") else {
        panic!("late connection was published after shutdown")
    };
    assert_eq!(failure.kind, Kind::Cancelled);
    assert!(
        client
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    );
    drop(fixture);
}

struct BackpressureFixture {
    client: AnyTlsClient,
    first: AnyTlsUploadReady,
    second: AnyTlsUploadReady,
    peer: DuplexStream,
    other_peer: DuplexStream,
    session: Arc<AnyTlsSessionInner>,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

async fn backpressure_fixture() -> BackpressureFixture {
    let (fixture, _) = test_client();
    let Fixture {
        client, mut peers, ..
    } = fixture;
    let first = open(&client).await;
    let second = open(&client).await;
    let mut peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut peer).await;
    let mut other_peer = peers.recv().await.unwrap();
    drain_authentication_and_first_open(&mut other_peer).await;
    let session = any_session(&client);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *session
        .writer_probe
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((Arc::clone(&entered), Arc::clone(&release)));
    BackpressureFixture {
        client,
        first,
        second,
        peer,
        other_peer,
        session,
        entered,
        release,
    }
}

fn fill_data_commands(session: &AnyTlsSessionInner) {
    for _ in 0..COMMAND_CAPACITY {
        let (response, _) = oneshot::channel();
        session
            .commands
            .try_send(SessionCommand::Write {
                sid: 1,
                data: b"x".to_vec(),
                response,
            })
            .unwrap();
    }
    let (response, _) = oneshot::channel();
    assert!(matches!(
        session.commands.try_send(SessionCommand::Write {
            sid: 1,
            data: b"overflow".to_vec(),
            response,
        }),
        Err(mpsc::error::TrySendError::Full(_))
    ));
}

async fn wait_for_controls(session: &AnyTlsSessionInner, count: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while CONTROL_CAPACITY - session.controls.capacity() < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn frames_through_after(peer: &mut DuplexStream) -> Vec<(FrameHeader, Vec<u8>)> {
    let mut frames = Vec::new();
    loop {
        let (header, payload) = read_frame(peer).await;
        if header.command == Command::Waste {
            continue;
        }
        let finished =
            header.command == Command::Psh && header.stream_id == 1 && payload == b"after";
        frames.push((header, payload));
        if finished {
            return frames;
        }
    }
}

fn command_count(frames: &[(FrameHeader, Vec<u8>)], command: Command, sid: u32) -> usize {
    frames
        .iter()
        .filter(|(header, _)| header.command == command && header.stream_id == sid)
        .count()
}

#[tokio::test(start_paused = true)]
async fn full_data_queue_slow_flow_keeps_control_and_other_session_live() {
    let BackpressureFixture {
        client,
        mut first,
        mut second,
        mut peer,
        mut other_peer,
        session,
        entered,
        release,
    } = backpressure_fixture().await;
    let mut waiting = Box::pin(first.writer.write(b"blocked"));
    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    tokio::select! {()=&mut entered_wait=>{},_= &mut waiting=>panic!("gate")}
    fill_data_commands(&session);
    let mut incoming = Vec::new();
    for _ in 0..=INBOUND_CAPACITY {
        incoming.extend_from_slice(&encode_frame(Command::Psh, 1, b"s").unwrap());
    }
    incoming.extend_from_slice(&encode_frame(Command::HeartRequest, 91, &[]).unwrap());
    let control = session.stream_control(1).expect("live first stream");
    peer.write_all(&incoming).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), control.terminated())
        .await
        .expect("stalled writer must not prevent slow stream retirement");
    wait_for_controls(&session, 2).await;
    release.notify_one();
    assert!(waiting.await.is_err());
    read_until(&mut peer, Command::Fin, 1).await;
    read_until(&mut peer, Command::HeartResponse, 91).await;
    second.writer.write(b"after").await.unwrap();
    read_until(&mut other_peer, Command::Psh, 1).await;
    other_peer
        .write_all(&encode_frame(Command::Psh, 1, b"ok").unwrap())
        .await
        .unwrap();
    let mut buffer = [0u8; 2];
    assert_eq!(second.reader.read(&mut buffer).await.unwrap(), 2);
    assert_eq!(&buffer, b"ok");
    assert!(!session.is_closed());
    drop((first, second));
    client.shutdown().await;
}

#[tokio::test]
async fn full_data_queue_raii_drop_queues_fin_once_without_session_failure() {
    let BackpressureFixture {
        client,
        first,
        second,
        mut peer,
        other_peer,
        session,
        entered,
        release,
    } = backpressure_fixture().await;
    let (response, receipt) = oneshot::channel();
    session
        .commands
        .send(SessionCommand::Write {
            sid: 1,
            data: b"not-yet-written".to_vec(),
            response,
        })
        .await
        .unwrap();
    entered.notified().await;
    fill_data_commands(&session);
    drop(first.writer);
    peer.write_all(&encode_frame(Command::HeartRequest, 92, &[]).unwrap())
        .await
        .unwrap();
    wait_for_controls(&session, 2).await;
    release.notify_one();
    assert!(receipt.await.unwrap().is_err());
    let mut fins = 0;
    loop {
        let (header, _) = read_frame(&mut peer).await;
        if header.command == Command::Waste {
            continue;
        }
        if header.command == Command::HeartResponse && header.stream_id == 92 {
            break;
        }
        assert_eq!(header.command, Command::Fin);
        assert_eq!(header.stream_id, 1);
        fins += 1;
    }
    assert_eq!(fins, 1);
    tokio::time::timeout(Duration::from_secs(1), async {
        while session.commands.capacity() != COMMAND_CAPACITY {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!session.is_closed());
    assert_eq!(session.slot_count(), 0);
    assert!(session.admits_new(None));
    drop((first.reader, second, other_peer));
    client.shutdown().await;
}

#[tokio::test]
async fn full_data_queue_heartbeats_precede_queued_data_without_session_failure() {
    let BackpressureFixture {
        client,
        mut first,
        mut second,
        mut peer,
        other_peer,
        session,
        entered,
        release,
    } = backpressure_fixture().await;
    let mut waiting = Box::pin(first.writer.write(b"blocked"));
    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    tokio::select! {()=&mut entered_wait=>{},_= &mut waiting=>panic!("gate")}
    fill_data_commands(&session);
    peer.write_all(&encode_frame(Command::HeartRequest, 93, &[]).unwrap())
        .await
        .unwrap();
    peer.write_all(&encode_frame(Command::HeartRequest, 94, &[]).unwrap())
        .await
        .unwrap();
    wait_for_controls(&session, 2).await;
    release.notify_one();
    waiting.await.unwrap();
    first.writer.write(b"after").await.unwrap();
    second.writer.write(b"other-session").await.unwrap();
    let frames = frames_through_after(&mut peer).await;
    assert_eq!(frames[0].1, b"blocked");
    assert_eq!(frames[1].0.command, Command::HeartResponse);
    assert_eq!(frames[1].0.stream_id, 93);
    assert_eq!(frames[2].0.command, Command::HeartResponse);
    assert_eq!(frames[2].0.stream_id, 94);
    assert_eq!(command_count(&frames, Command::Fin, 1), 0);
    assert!(!session.is_closed());
    assert_eq!(session.active_count(), 1);
    drop((first, second, other_peer));
    client.shutdown().await;
}

#[test]
fn default_fixture_scheme_is_the_protocol_default() {
    let (fixture, _) = test_client();
    assert_eq!(
        fixture.client.inner.scheme().raw_scheme(),
        DEFAULT_PADDING_SCHEME.as_bytes()
    );
}

#[tokio::test]
async fn maintainer_busy_session_must_not_couple_independent_flows() {
    let (fixture, _) = test_client();
    let first = open(&fixture.client).await;
    let mut second = open(&fixture.client).await;
    let physical_sessions = fixture.client.inner.sessions.lock().unwrap().len();
    first.writer.abort_session();
    let independent_write = second.writer.write(b"independent-second-flow").await;
    println!(
        "MAINTAINER physical_sessions={physical_sessions}; second_flow_after_first_abort={independent_write:?}"
    );
    drop(first);
    drop(second);
    fixture.client.shutdown().await;
    assert_eq!(
        physical_sessions, 2,
        "The fixed AnyTLS client contract only leases idle sessions; an occupied session must not accept another logical flow"
    );
    assert!(
        independent_write.is_ok(),
        "Aborting one independent flow must not abort the other physical session"
    );
}

struct MaintainerPanicReader {
    io: DuplexStream,
    trigger: Arc<AtomicBool>,
    wake: Arc<Mutex<Option<std::task::Waker>>>,
}
impl AsyncRead for MaintainerPanicReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        assert!(
            !this.trigger.load(Ordering::Acquire),
            "maintainer injected reader-worker failure"
        );
        *this.wake.lock().unwrap() = Some(cx.waker().clone());
        Pin::new(&mut this.io).poll_read(cx, output)
    }
}
impl AsyncWrite for MaintainerPanicReader {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, input)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
#[tokio::test]
async fn maintainer_worker_failure_still_retires_supervisor_and_registry() {
    let trigger = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(Mutex::new(None));
    let (send, _peers) = mpsc::unbounded_channel();
    let connector: AnyTlsConnector = {
        let trigger = Arc::clone(&trigger);
        let wake = Arc::clone(&wake);
        Arc::new(move |_, _, _, _| {
            let (io, peer) = tokio::io::duplex(1024 * 1024);
            send.send(peer).unwrap();
            let io = MaintainerPanicReader {
                io,
                trigger: Arc::clone(&trigger),
                wake: Arc::clone(&wake),
            };
            Box::pin(async move { Ok(AnyTlsConnection::new(Box::new(io), None, None)) })
        })
    };
    let client = AnyTlsClient::new(
        connector,
        Arc::new(RawCounters::default()),
        b"test-password",
        Duration::from_hours(1),
        Duration::from_hours(1),
        0,
    );
    let ready = open(&client).await;
    let session = client
        .inner
        .sessions
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let handle = session.task.lock().unwrap().take().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while wake.lock().unwrap().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    trigger.store(true, Ordering::Release);
    wake.lock().unwrap().take().unwrap().wake();
    let joined = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .unwrap();
    let registry_entries = client.inner.sessions.lock().unwrap().len();
    let slots = session.slot_count();
    println!(
        "MAINTAINER supervisor_join={joined:?}; retained_registry_entries={registry_entries}; retained_stream_slots={slots}"
    );
    drop(ready);
    client.shutdown().await;
    assert!(
        joined.is_ok(),
        "The supervisor must handle a completed/failed worker without polling its JoinHandle twice"
    );
    assert_eq!(
        registry_entries, 0,
        "Failed session must be removed from registry"
    );
    assert_eq!(slots, 0, "Failed session must retire stream controls");
}

#[tokio::test]
async fn anytls_set_ntp_clock_evicts_expired_pooled_session_on_clock_shift() {
    let host_secs = weneed_platform_net::ntp_clock::system_now_unix_ms().div_euclid(1000);
    let cert_not_after = host_secs + 600;
    let connects = Arc::new(AtomicUsize::new(0));
    let (send, mut peers) = mpsc::unbounded_channel();
    let connector: AnyTlsConnector = {
        let connects = Arc::clone(&connects);
        Arc::new(move |_, _, _, _| {
            connects.fetch_add(1, Ordering::AcqRel);
            let (io, peer) = tokio::io::duplex(64 * 1024);
            send.send(peer).unwrap();
            Box::pin(async move {
                Ok(AnyTlsConnection::new(Box::new(io), None, None)
                    .with_tls_meta(None, None, Some(cert_not_after)))
            })
        })
    };
    let client = AnyTlsClient::new(
        connector,
        Arc::new(RawCounters::default()),
        b"ntp-test-pw",
        Duration::from_hours(1),
        Duration::from_hours(1),
        1,
    );

    let clock = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(true));
    client.set_ntp_clock(Some(Arc::clone(&clock)));

    // Positive: before cert_not_after (offset 0), idle session is reused on second open.
    let mut first = open(&client).await;
    let _p1 = peers.recv().await.unwrap();
    first.writer.close_session().await.unwrap();
    drop(first);
    assert_eq!(connects.load(Ordering::Acquire), 1);

    let mut second = open(&client).await;
    second.writer.close_session().await.unwrap();
    drop(second);
    assert_eq!(
        connects.load(Ordering::Acquire),
        1,
        "unexpired pooled AnyTLS session must be reused"
    );

    // Negative / eviction: advance NTP clock past cert_not_after (+3600s) -> pooled session must be evicted and re-dialed!
    clock.apply_sample(3_600_000, host_secs * 1000, 4);
    assert!(client.current_now_unix_secs_for_test() >= cert_not_after);
    let mut third = open(&client).await;
    let _p2 = peers.recv().await.unwrap();
    assert_eq!(
        connects.load(Ordering::Acquire),
        2,
        "NTP clock shift past cert notAfter must evict stale AnyTLS session and dial fresh connection"
    );
    third.writer.close_session().await.unwrap();
    drop(third);
    client.shutdown().await;
}

#[test]
fn anytls_endpoint_forwards_set_ntp_clock_to_pool_client() {
    let cfg = weneed_config_adapter::parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080}
            }],
            "outbound": [{
                "tag": "anytls-out",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 8443},
                "security": {"type": "none"},
                "settings": {"password": "pw"}
            }],
            "route": {"final": "anytls-out"}
        })
        .to_string(),
    )
    .unwrap();
    let mut ep = crate::anytls_native::AnyTlsEndpoint::prepare(
        &cfg.outbounds()[0],
        crate::vless_raw_native::RawEndpointPrepareContext::standalone(
            crate::PlatformNetwork::default(),
            Arc::new(RawCounters::default()),
        ),
    )
    .expect("prepare standalone AnyTLS client");
    let host_secs = weneed_platform_net::ntp_clock::system_now_unix_ms().div_euclid(1000);
    let clock = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(true));
    clock.apply_sample(7_200_000, host_secs * 1000, 3);
    ep.set_ntp_clock(Some(Arc::clone(&clock)));
    assert!(
        ep.client().current_now_unix_secs_for_test() >= host_secs + 7_190,
        "AnyTlsEndpoint::set_ntp_clock must propagate live NTP offset to AnyTlsClient"
    );
}
