// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pause the client driver between upload EOF and the final server submission.
//! The independently supervised host must not discard unsent response bytes.
use super::{
    Arc, AsyncReadExt, CancellationToken, CoreControl, CoreInstance, Duration, End, Instant,
    Ipv4Addr, LIMIT, Network, RawSessionFacts, RawUploadReady, SessionOwners, TcpListener, Vector,
    prepare_portal, target, wait,
};
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use weneed_protocols::hooks::{BoxedNativeRead, BoxedNativeWrite};

const BODY: usize = 65_536;

struct Pending {
    server: CoreInstance,
    client: Vector,
    owners: SessionOwners,
    read: BoxedNativeRead,
    write: BoxedNativeWrite,
    peer: TcpStream,
}

async fn pause_after_upload() -> Pending {
    let (server, client, owners) = prepare_portal(16, 4, false);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("target");
    let dest = target(Network::Tcp, listener.local_addr().expect("address").port());
    let ready = client
        .connect(
            &dest,
            Instant::now() + LIMIT,
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("old connection");
    let RawUploadReady::External(stream) = ready else {
        panic!("expected QUIC");
    };
    let (read, mut write) = stream.into_split_boxed();
    assert_eq!(write.0.write_boxed(b"old").await.expect("upload"), 3);
    write.0.finish_upload_boxed().await.expect("upload FIN");
    let (mut peer, _) = listener.accept().await.expect("accept");
    let mut body = Vec::new();
    peer.read_to_end(&mut body).await.expect("request EOF");
    assert_eq!(body, b"old");
    wait(&server.control(), 0, 1).await;
    let peer = peer.into_std().expect("handoff");
    peer.set_nonblocking(false).expect("blocking target");
    peer.set_write_timeout(Some(LIMIT)).expect("send deadline");
    Pending {
        server,
        client,
        owners,
        read,
        write,
        peer,
    }
}

fn wait_on_server(control: &CoreControl, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "server stalled: status={:?} raw={:?}",
            control.status(),
            control.native_raw_socks_snapshot()
        );
        std::thread::park_timeout(Duration::from_millis(5));
    }
}

fn submit(control: &CoreControl, peer: &mut TcpStream) {
    peer.write_all(&vec![0x5c; BODY]).expect("submit response");
    peer.shutdown(Shutdown::Write).expect("response FIN");
    wait_on_server(control, || {
        let current = control.native_raw_socks_snapshot().expect("service");
        assert!(current.reports_completed <= 1, "{current:?}");
        current.reports_completed == 1
            && current.active_sessions() == 0
            && current.registry_entries == 0
    });
    let record = control
        .take_native_raw_socks_session()
        .expect("one terminal");
    assert_eq!(record.report.result, Ok(End::DirectionsClosed));
    assert_eq!(
        record.report.counters.downlink.committed_bytes,
        u64::try_from(BODY).expect("byte count")
    );
}

fn resume(mut paused: Pending, runtime: &tokio::runtime::Runtime, deliver: bool) -> usize {
    let control = paused.server.control();
    let mut received = Vec::new();
    runtime.block_on(async {
        if deliver {
            let response = tokio::time::timeout(LIMIT, async {
                let mut buffer = vec![0u8; 8192];
                loop {
                    match paused.read.0.read_boxed(&mut buffer).await {
                        Ok(0) => break Ok(()),
                        Ok(n) => {
                            received.extend_from_slice(&buffer[..n]);
                            assert!(received.len() <= BODY);
                        }
                        Err(error) => break Err(error),
                    }
                }
            })
            .await;
            assert!(
                matches!(response, Ok(Ok(()))),
                "incomplete response: {response:?}, received={} expected={BODY}, status={:?}",
                received.len(),
                control.status()
            );
            assert_eq!(received.len(), BODY);
            assert!(received.iter().all(|b| *b == 0x5c));
        }
        drop((paused.read, paused.write));
        tokio::time::timeout(LIMIT, async {
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            while !control.status().terminal_report_available() {
                tick.tick().await;
            }
        })
        .await
        .expect("autonomous retirement before client shutdown");
        paused.owners.shutdown(Duration::from_secs(8)).await;
        let mut metrics = None;
        paused.owners.include_snapshot(&mut metrics);
        let metrics = metrics.expect("client counters");
        assert!(metrics.clean(), "{metrics:?}");
        assert_eq!(metrics.connections_established, 1);
        drop(paused.client);
    });
    let report = paused.server.wait().expect("server joined");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(control.quic_memory_snapshot().used_bytes, 0);
    assert!(control.take_native_raw_socks_session().is_none());
    received.len()
}

fn supervised(before_reply: bool, immediate: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("manual client");
    let mut paused = runtime.block_on(pause_after_upload());
    let control = paused.server.control();
    if before_reply {
        control.stop_accepting_listeners();
        control.retire_after_drain(None);
        assert!(control.has_active_sessions());
    }
    submit(&control, &mut paused.peer);
    if !before_reply {
        control.stop_accepting_listeners();
        control.retire_after_drain(immediate.then_some(Duration::ZERO));
    }
    let busy = control.has_active_sessions();
    if !busy || immediate {
        wait_on_server(&control, || control.status().terminal_report_available());
    }
    let stopped = control.status().terminal_report_available();
    println!(
        "SUBMISSION before_reply={before_reply} immediate={immediate} submitted={BODY} busy={busy} stopped={stopped}"
    );
    let bytes = resume(paused, &runtime, !immediate);
    assert_eq!(stopped, immediate);
    assert!(immediate || busy);
    println!(
        "DELIVERY before_reply={before_reply} immediate={immediate} received={bytes} clean=true"
    );
}

#[test]
fn protecting_an_old_response_survives_an_early_listener_stop() {
    supervised(true, false);
}

#[test]
fn local_terminal_cannot_drop_a_queued_response_on_retirement() {
    supervised(false, false);
}

#[test]
fn an_authorized_immediate_retirement_does_not_wait_for_delivery() {
    supervised(false, true);
}
