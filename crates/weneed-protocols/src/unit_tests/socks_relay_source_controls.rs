// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual socket source observations without enabling the optional sink.
use super::relay::{
    RELAY_BUFFER_BYTES, RelayReader, RelayWriter, relay_control, relay_retry_wait,
};
use super::relay_io::{RelayClientIo, retry_io};
use super::*;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    (socket, peer)
}

fn owner(client: TcpStream) -> RelayAbort {
    RelayAbort {
        first_io: OnceLock::new(),
        aborted: AtomicBool::new(false),
        client,
        target: None,
        policy: None,
    }
}

#[test]
fn first_source_survives_opposite_terminal_priority_and_abort() {
    let (socket, peer) = pair();
    let expected_peer = peer.local_addr().unwrap();
    let abort = owner(socket);
    let cancellation = CancellationToken::new();
    let first = io::Error::from_raw_os_error(10054);
    let later = io::Error::from_raw_os_error(10022);
    let (sent, received) = std::sync::mpsc::channel();
    let (uplink, downlink) = std::thread::scope(|scope| {
        let downlink = scope.spawn(|| {
            abort.record_io(
                SocksRelayIoStage::Read,
                SocksRelayDirection::Downlink,
                SocksRelayOperation::Read,
                &first,
                &cancellation,
            );
            abort.abort();
            sent.send(()).unwrap();
            relay_read_error_outcome(SocksRelayDirection::Downlink, &first, &cancellation)
        });
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        abort.record_io(
            SocksRelayIoStage::Read,
            SocksRelayDirection::Uplink,
            SocksRelayOperation::Read,
            &later,
            &cancellation,
        );
        (
            relay_read_error_outcome(SocksRelayDirection::Uplink, &later, &cancellation),
            downlink.join().unwrap(),
        )
    });
    let fact = abort.first_io.get().copied().unwrap();
    assert_eq!(fact.raw_os_error, Some(10054));
    assert_eq!(fact.direction, SocksRelayDirection::Downlink);
    assert_eq!(fact.socks_peer, Some(expected_peer));
    assert!(!fact.relay_aborted);
    assert!(abort.is_aborted());
    assert_eq!(
        classify_relay_outcomes(uplink, downlink, &cancellation),
        Err(SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Uplink,
            operation: SocksRelayOperation::Read,
            kind: later.kind(),
        })
    );
}

#[test]
fn raw_none_stays_missing_and_later_error_cannot_requery_socket() {
    let (socket, _peer) = pair();
    let abort = owner(socket);
    let cancellation = CancellationToken::new();
    let error = io::Error::from(io::ErrorKind::TimedOut);
    abort.record_io(
        SocksRelayIoStage::Read,
        SocksRelayDirection::Uplink,
        SocksRelayOperation::Read,
        &error,
        &cancellation,
    );
    let first = abort.first_io.get().copied().unwrap();
    assert_eq!(first.raw_os_error, None);
    cancellation.cancel();
    abort.abort();
    abort.record_io(
        SocksRelayIoStage::Write,
        SocksRelayDirection::Downlink,
        SocksRelayOperation::Write,
        &io::Error::from_raw_os_error(10054),
        &cancellation,
    );
    assert_eq!(abort.first_io.get().copied(), Some(first));
}

#[test]
fn actual_nonblocking_client_retains_clear_timeouts_across_clones_and_writes() {
    let (socket, mut peer) = pair();
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    let cancellation = CancellationToken::new();
    let mut client = RelayClientIo::prepare(socket, &cancellation)
        .unwrap()
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let abort = owner(client.socket().try_clone().unwrap());
    client.read_poll(Duration::from_millis(1)).unwrap();
    writer.write_poll(Duration::from_millis(1)).unwrap();
    assert_eq!(abort.client.read_timeout().unwrap(), None);
    assert_eq!(abort.client.write_timeout().unwrap(), None);
    let mut buffer = [0; 4];
    assert_eq!(
        client.read(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    writer.write_all(b"echo").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    peer.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"echo");
    assert!(abort.first_io.get().is_none());
}

#[test]
#[ignore = "bounded actual Windows backpressure control, run explicitly once per affected source"]
fn actual_wouldblock_waits_then_transfers_only_uncommitted_bytes() {
    const BYTES: usize = 256 * 1024;
    let (socket, mut peer) = pair();
    socket2::SockRef::from(&socket)
        .set_send_buffer_size(4096)
        .unwrap();
    socket2::SockRef::from(&peer)
        .set_recv_buffer_size(4096)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let cancellation = CancellationToken::new();
    let client = RelayClientIo::prepare(socket, &cancellation)
        .unwrap()
        .unwrap();
    let abort = owner(client.socket().try_clone().unwrap());
    let mut writer = RelayWriter::Client(client);
    let payload: Vec<_> = (0..BYTES)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let (release, held) = std::sync::mpsc::sync_channel(1);
    let mut committed = 0;
    let mut waits = 0;
    let mut wouldblocks = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            held.recv_timeout(Duration::from_secs(5))
                .expect("actual write WouldBlock was not observed in the fixed 256KiB fixture");
            let mut data = Vec::new();
            peer.read_to_end(&mut data).unwrap();
            data
        });
        while committed < payload.len() {
            assert!(Instant::now() < deadline, "fixture budget exceeded");
            assert!(
                relay_control(&cancellation, &abort)
                    .is_none()
            );
            // Match the product's 16KiB relay offers. A single oversized
            // Windows send can be accepted in full before backpressure is
            // visible to the following call.
            let end = (committed + RELAY_BUFFER_BYTES).min(payload.len());
            match writer.write(&payload[committed..end]) {
                Ok(0) => panic!("unexpected write zero"),
                Ok(count) => committed += count,
                Err(error) => {
                    if error.kind() == io::ErrorKind::WouldBlock {
                        wouldblocks += 1;
                        if wouldblocks == 1 {
                            release.try_send(()).unwrap();
                        }
                    }
                    assert!(retry_io(
                        writer.nonblocking_client(),
                        error.kind(),
                        Duration::from_millis(1),
                        |duration| {
                            waits += 1;
                            relay_retry_wait(
                                &cancellation,
                                &abort,
                                duration,
                            );
                        }
                    ));
                }
            }
        }
        writer.close_write().unwrap();
        assert_eq!(reader.join().unwrap(), payload);
    });
    assert!(wouldblocks > 0);
    assert_eq!(waits, wouldblocks);
    assert_eq!(committed, BYTES);
    assert!(abort.first_io.get().is_none());
    println!("RELAY_WRITE_CONTROL|bytes={committed}|actual_wouldblocks={wouldblocks}|wait_requests={waits}|offer_cap={RELAY_BUFFER_BYTES}");
}

#[test]
#[ignore = "bounded actual Windows read-wait and caller-cancel control"]
fn actual_read_wouldblock_then_slow_chunks_or_same_caller_cancel() {
    for cancel in [false, true] {
        let (socket, mut peer) = pair();
        let cancellation = CancellationToken::new();
        let client = RelayClientIo::prepare(socket, &cancellation)
            .unwrap()
            .unwrap();
        let abort = owner(client.socket().try_clone().unwrap());
        let mut reader = RelayReader::Client(client);
        let (release, held) = std::sync::mpsc::sync_channel(1);
        let mut observed = 0;
        let mut waits = 0;
        let mut bytes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(4);
        std::thread::scope(|scope| {
            let token = &cancellation;
            let peer = &mut peer;
            let producer = scope.spawn(move || {
                held.recv_timeout(Duration::from_secs(3)).unwrap();
                if cancel {
                    token.cancel();
                } else {
                    for _ in 0..8 {
                        peer.write_all(&[7; 256]).unwrap();
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    peer.shutdown(Shutdown::Write).unwrap();
                }
            });
            let mut buffer = [0; 256];
            loop {
                assert!(Instant::now() < deadline);
                if let Some(outcome) =
                    relay_control(&cancellation, &abort)
                {
                    assert!(cancel);
                    assert_eq!(outcome, RelayDirectionOutcome::Cancelled);
                    break;
                }
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        assert!(!cancel);
                        break;
                    }
                    Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                    Err(error) => {
                        if error.kind() == io::ErrorKind::WouldBlock {
                            observed += 1;
                            if observed == 1 {
                                release.try_send(()).unwrap();
                            }
                        }
                        assert!(retry_io(
                            reader.nonblocking_client(),
                            error.kind(),
                            Duration::from_millis(1),
                            |duration| {
                                waits += 1;
                                relay_retry_wait(
                                    &cancellation,
                                    &abort,
                                    duration,
                                );
                            }
                        ));
                    }
                }
            }
            producer.join().unwrap();
        });
        assert!(observed > 0);
        assert_eq!(waits, observed);
        assert_eq!(bytes, if cancel { vec![] } else { vec![7; 2048] });
        assert!(abort.first_io.get().is_none());
    }
}


#[test]
#[ignore = "requires a fresh process with WENEED_H2_DIAG_OBSERVE=1; first-event/socket qualification"]
fn diagnostic_first_winner_binds_actual_socket_and_never_records_later_error() {
    assert!(weneed_transport_core::diag_observe::enabled(), "explicit diagnostic environment is required");
    let (socket, peer) = pair();
    let expected_peer = peer.local_addr().unwrap();
    let expected_local = socket.local_addr().unwrap();
    let abort = owner(socket);
    let caller = CancellationToken::new();
    let original = io::Error::new(io::ErrorKind::ConnectionAborted,
        crate::vless::VlessRuntimeError::Session(weneed_vless_session::SessionError::Wire(
            weneed_vless_wire::WireError::Io(io::Error::from_raw_os_error(10054)),
        )));
    abort.record_io(SocksRelayIoStage::Read, SocksRelayDirection::Downlink,
        SocksRelayOperation::Read, &original, &caller);
    let first = *abort.first_io.get().unwrap();
    caller.cancel();
    abort.abort();
    abort.record_io(SocksRelayIoStage::Write, SocksRelayDirection::Uplink,
        SocksRelayOperation::Write, &io::Error::from_raw_os_error(10022), &caller);
    assert_eq!(abort.first_io.get(), Some(&first));
    assert_eq!(first.socks_peer, Some(expected_peer));
    assert_eq!(first.socks_local, Some(expected_local));
    assert!(!first.caller_cancelled && !first.relay_aborted);
    assert_eq!(original.kind(), io::ErrorKind::ConnectionAborted);
    assert!(original.get_ref().unwrap().is::<crate::vless::VlessRuntimeError>());
    let events = weneed_transport_core::diag_observe::report_lines().into_iter()
        .filter(|line| line.starts_with("lifecycle_events="))
        .collect::<Vec<_>>().join("\n");
    assert_eq!(events.matches("sync:relay_first_io%7C").count(), 1);
    assert!(events.contains(&format!("socks_peer=Some({expected_peer})")));
    assert!(events.contains(&format!("socks_local=Some({expected_local})")));
    assert!(events.contains(&format!("thread={:?}", std::thread::current().id())));
    assert!(events.contains("raw=Some(10054)"));
    assert!(!events.contains("raw=Some(10022)"));
}
