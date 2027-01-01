// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One physical parent can stay connected while the listener drains its requests.
use super::{
    Arc, AsyncReadExt, AsyncWriteExt, CancellationToken, CoreControl, CoreInstance, Duration, End,
    ErrorKind, Instant, Ipv4Addr, LIMIT, Network, RawSessionFacts, RawUploadReady, SessionOwners,
    TcpListener, UdpSocket, Vector, VlessRawFailureKind, VlessRawPhase, prepare_portal, target,
    wait,
};
use weneed_protocols::udp_hooks::{MultiTargetUdpPair, UdpDispatchError};

#[path = "portal_delivery.rs"]
mod delivery;

async fn send_packet(pair: &mut MultiTargetUdpPair, peer: &UdpSocket, value: u8) {
    let destination = target(Network::Udp, peer.local_addr().expect("UDP address").port());
    pair.1.send_to(&destination, &[value]).await.expect("send");
    let mut data = [0; 2];
    let (n, origin) = peer.recv_from(&mut data).await.expect("UDP delivery");
    assert_eq!(&data[..n], &[value]);
    assert_eq!(peer.send_to(&data[..n], origin).await.expect("echo"), n);
    let (address, packet) = pair.0.recv_with_addr().await.expect("UDP reply");
    assert_eq!((address, packet), (destination, vec![value]));
}

async fn attempt_tcp(vector: &Vector) -> bool {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("new target");
    let address = target(
        Network::Tcp,
        listener.local_addr().expect("TCP address").port(),
    );
    match vector
        .connect(
            &address,
            Instant::now() + LIMIT,
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
    {
        Ok(RawUploadReady::External(stream)) => {
            let (mut read, mut write) = stream.into_split_boxed();
            write.0.finish_upload_boxed().await.expect("unexpected FIN");
            let (mut peer, _) = listener.accept().await.expect("unexpected target");
            assert_eq!(peer.read(&mut [0; 1]).await.expect("unexpected EOF"), 0);
            peer.shutdown().await.expect("unexpected close");
            assert_eq!(
                read.0
                    .read_boxed(&mut [0; 1])
                    .await
                    .expect("unexpected reply"),
                0
            );
            true
        }
        Ok(_) => panic!("expected pooled transport"),
        Err(error) => {
            assert_eq!(error.phase, VlessRawPhase::ResponseHeader);
            assert_eq!(
                error.kind,
                VlessRawFailureKind::Io(ErrorKind::UnexpectedEof)
            );
            false
        }
    }
}

async fn attempt_udp(vector: &Vector, peer: &UdpSocket) -> bool {
    let destination = target(Network::Udp, peer.local_addr().expect("UDP address").port());
    match vector
        .associate(
            &destination,
            true,
            Instant::now() + LIMIT,
            &CancellationToken::new(),
            None,
        )
        .await
    {
        Ok(connection) => {
            let Ok(mut pair) = connection.try_into_multi_target() else {
                panic!("expected a multi-target association");
            };
            send_packet(&mut pair, peer, 17).await;
            pair.1.close().await.expect("close unexpected association");
            true
        }
        Err(error) => {
            assert_eq!(error, UdpDispatchError::Wire);
            false
        }
    }
}

fn check_client(owners: &SessionOwners) {
    let mut current = None;
    owners.include_snapshot(&mut current);
    let client = current.expect("live client");
    assert_eq!(client.connections, 1, "{client:?}");
    assert_eq!(client.active_connections(), 1, "{client:?}");
    assert_eq!(client.connections_established, 1);
    assert!(client.sockets_opened > client.sockets_closed, "{client:?}");
    assert_eq!(client.streams, 0);
}

async fn wait_for_delivery(
    control: &CoreControl,
    owners: &SessionOwners,
    tracked: bool,
    expected: usize,
) {
    let initial = control.has_active_sessions();
    let original = control.stats_snapshot().active_connections;
    assert_eq!(original.len(), usize::from(tracked), "{original:?}");
    check_client(owners);
    // Publication and transport acknowledgement have different owners.
    // Neither side may be shut down to make the second condition true.
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    tokio::time::timeout(LIMIT / 2, async {
        while control.has_active_sessions() {
            let observed = control.native_raw_socks_snapshot().expect("in flight");
            assert_eq!(observed.reports_completed, expected);
            assert_eq!(
                (observed.registry_entries, observed.active_sessions()),
                (0, 0)
            );
            assert!(!control.status().shutdown_requested());
            check_client(owners);
            tick.tick().await;
        }
    })
    .await
    .unwrap_or_else(|error| {
        panic!(
            "delivery pending {error}: {:?} {:?}",
            control.status(),
            control.native_raw_socks_snapshot()
        )
    });
    assert!(!control.status().shutdown_requested());
    assert!(!control.has_active_sessions());
    assert_eq!(control.stats_snapshot().active_connections, original);
    check_client(owners);
    println!(
        "TRANSPORT_IDLE tracked={tracked} initially_busy={initial} busy=false parents=1 client_open=true shutdown=false"
    );
}

async fn release(
    server: CoreInstance,
    owners: SessionOwners,
    control: &CoreControl,
    expected: usize,
) {
    control.retire_after_drain(None);
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    while !control.status().terminal_report_available() {
        tick.tick().await;
    }
    let stopped = tokio::task::spawn_blocking(move || server.wait())
        .await
        .expect("server joined")
        .expect("final report");
    owners.shutdown(Duration::from_secs(8)).await;
    let mut metrics = None;
    owners.include_snapshot(&mut metrics);
    let client = metrics.expect("client snapshot");
    assert!(
        client.clean() && stopped.is_clean(),
        "{client:?} {stopped:?}"
    );
    assert_eq!(client.connections_established, 1);
    let snapshot = control.native_raw_socks_snapshot().expect("closed");
    let records = control.drain_native_raw_socks_sessions();
    for record in &records {
        let report = &record.report;
        println!(
            "PORTAL_TERMINAL tracked={} id={} result={:?} bytes={}/{} close={:?} first={:?}",
            control.stats_collector().connections_tracking_enabled(),
            record.id,
            report.result,
            report.counters.uplink.committed_bytes,
            report.counters.downlink.committed_bytes,
            report.close_error,
            report.io.first_failure
        );
    }
    assert_eq!(
        (
            snapshot.active_sessions(),
            snapshot.registry_entries,
            snapshot.raw_io
        ),
        (0, 0, 0)
    );
    assert_eq!(
        (snapshot.reports_completed, snapshot.directions_closed),
        (expected, expected)
    );
    assert_eq!(control.stats_collector().active_connection_count(), 0);
    assert_eq!(control.quic_memory_snapshot().used_bytes, 0);
    assert_eq!(records.len(), expected);
    assert!(
        records
            .iter()
            .all(|record| record.report.result == Ok(End::DirectionsClosed))
    );
}

async fn exercise(tracked: bool) {
    let (server, vector, owners) = prepare_portal(16, 4, tracked);
    let control = server.control();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("TCP");
    let address = target(Network::Tcp, listener.local_addr().expect("target").port());
    let token = CancellationToken::new();
    let ready = vector
        .connect(
            &address,
            Instant::now() + LIMIT,
            &token,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("original TCP request");
    let RawUploadReady::External(stream) = ready else {
        panic!("expected a QUIC stream");
    };
    let (mut rx, mut tx) = stream.into_split_boxed();
    assert_eq!(tx.0.write_boxed(b"old").await.expect("payload"), 3);
    tx.0.finish_upload_boxed().await.expect("upload FIN");
    let (mut peer, _) = listener.accept().await.expect("TCP target");
    let mut body = Vec::new();
    peer.read_to_end(&mut body).await.expect("target EOF");
    assert_eq!(body, b"old");

    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("first UDP target");
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("second UDP target");
    let destination = target(
        Network::Udp,
        first.local_addr().expect("first target").port(),
    );
    let old = vector
        .associate(&destination, true, Instant::now() + LIMIT, &token, None)
        .await
        .expect("existing UDP association");
    let Ok(mut datagrams) = old.try_into_multi_target() else {
        panic!("multi-target UDP");
    };
    send_packet(&mut datagrams, &first, 1).await;
    wait(&control, 0, 2).await;
    control.stop_accepting_listeners();
    assert!(control.listeners_released() && control.has_active_sessions());
    let tcp = attempt_tcp(&vector).await;
    let udp = attempt_udp(&vector, &second).await;
    let extra = usize::from(tcp) + usize::from(udp);
    wait(&control, extra, 2).await;
    peer.write_all(b"x").await.expect("response");
    peer.shutdown().await.expect("response FIN");
    let mut byte = [0];
    assert_eq!(rx.0.read_boxed(&mut byte).await.expect("old reply"), 1);
    assert_eq!(byte, *b"x");
    assert_eq!(rx.0.read_boxed(&mut byte).await.expect("old EOF"), 0);
    drop((rx, tx, peer));
    wait(&control, extra + 1, 1).await;
    assert!(control.has_active_sessions());
    send_packet(&mut datagrams, &second, 2).await;
    datagrams.1.close().await.expect("association ended");
    drop(datagrams);
    wait(&control, extra + 2, 0).await;

    wait_for_delivery(&control, &owners, tracked, extra + 2).await;
    let busy = control.has_active_sessions();
    let active = control.stats_snapshot().active_connections;
    assert_eq!(active.len(), usize::from(tracked), "{active:?}");
    if tracked {
        assert_eq!(active[0].network, "nowhere-quic");
    }
    println!("PRE_RELEASE tracked={tracked} tcp_admitted={tcp} udp_admitted={udp} busy={busy}");
    release(server, owners, &control, extra + 2).await;
    println!(
        "PORTAL_DRAIN tracked={tracked} tcp_admitted={tcp} udp_admitted={udp} busy={busy} physical={} old_reply=1 old_targets=2 reports={} clean=true",
        active.len(),
        extra + 2
    );
    assert!(!tcp && !udp && !busy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn retiring_a_listener_keeps_its_existing_requests_only() {
    tokio::time::timeout(LIMIT, Box::pin(exercise(false)))
        .await
        .expect("ordinary Portal drain");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn tracked_parent_remains_visible_without_owning_a_second_drain() {
    tokio::time::timeout(LIMIT, Box::pin(exercise(true)))
        .await
        .expect("tracked Portal drain");
}
