// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::core_host_raw_native::RawCoreTestFault;
use crate::{CoreControl, CoreNativeRawSocksReport, CoreNativeRawSocksSnapshot};
use std::io;

const POLL: Duration = Duration::from_millis(5);

struct Fixture {
    prepared: PreparedCorePlan,
    reservation: TcpListener,
    sentinel: TcpListener,
    address: SocketAddr,
    platform: PlatformNetwork,
}

impl Fixture {
    fn new(version: &str, password: bool) -> Self {
        let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
        let sentinel = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sentinel.set_nonblocking(true).unwrap();
        let address = reservation.local_addr().unwrap();
        let mut value = config_value(address, sentinel.local_addr().unwrap(), "raw");
        value["general"]["lifecycle"] = serde_json::json!({"shutdownDrainSecs":0});
        value["outbound"][0]["transport"] = serde_json::json!({
            "type":"xhttp","settings":{"httpVersion":version,"mode":"packet-up","path":"/test/"}
        });
        value["route"] = serde_json::json!({"rules":[{"when":{"dstIp":["127.0.0.2/32"]},"action":{"type":"reject"}}],"final":"raw"});
        if password {
            value["inbound"][0]["settings"]["users"] =
                serde_json::json!([{"username":"u","password":"p"}]);
        }
        let cfg = parse_native_config_json(&value.to_string()).unwrap();
        let session = SocksSessionPolicy::new(
            SocksHandshakePolicy::new(Duration::from_secs(4), POLL).unwrap(),
            Duration::from_secs(4),
            POLL,
        )
        .unwrap();
        let listener =
            SocksListenerPolicy::new(4, 8, POLL, Duration::from_secs(4), session).unwrap();
        let policy = CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(6))
            .and_then(|policy| {
                policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
            })
            .unwrap();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
        );
        let prepared =
            CoreInstanceBuilder::new(cfg, NoLocalDns, FirstAddress, platform.clone(), policy)
                .prepare()
                .unwrap();
        assert_eq!(prepared.listener_addrs(), &[address]);
        Self {
            prepared,
            reservation,
            sentinel,
            address,
            platform,
        }
    }
}

fn no_dial(sentinel: &TcpListener, platform: &PlatformNetwork) {
    assert_eq!(
        sentinel.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(platform.report().sockets_created(), 0);
}

fn released(raw: &CoreNativeRawSocksReport) {
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let s = raw.snapshot;
    assert_eq!(
        (
            s.active,
            s.handshakes,
            s.sockets,
            s.frontend_tasks,
            s.worker_threads
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(
        (s.reserved_active, s.reserved_handshakes, s.raw_io),
        (0, 0, 0)
    );
    assert_eq!(
        (s.auth.worker_alive, s.auth.queued, s.auth.active),
        (0, 0, 0)
    );
    assert_eq!(s.auth.submitted, s.auth.finished);
    assert_eq!(s.tasks_started, s.tasks_joined);
    assert!(
        raw.xhttp_tcp_tasks
            .is_none_or(|tasks| tasks.started == tasks.joined && !tasks.failed)
    );
}

fn wait_for(control: &CoreControl, ready: impl Fn(CoreNativeRawSocksSnapshot) -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let state = control.native_raw_socks_snapshot().unwrap();
        if ready(state) {
            return;
        }
        assert!(
            Instant::now() < until,
            "unexpected native owner state: {state:?}"
        );
        thread::sleep(POLL);
    }
}

fn read_bytes(socket: &mut TcpStream, bytes: &[u8]) {
    let mut got = vec![0; bytes.len()];
    socket.read_exact(&mut got).unwrap();
    assert_eq!(got, bytes);
}

#[test]
fn startup_faults_and_bind_conflict_release_each_xhttp_owner_without_socket_or_dns_work() {
    for version in ["h1", "h2"] {
        for fault in [
            Some(RawCoreTestFault::AfterRuntime),
            Some(RawCoreTestFault::AfterAuth),
            Some(RawCoreTestFault::AfterBind),
            Some(RawCoreTestFault::AfterListeners),
            None,
        ] {
            let Fixture {
                prepared,
                reservation,
                sentinel,
                address,
                platform,
            } = Fixture::new(version, true);
            let control = prepared.control();
            drop(reservation);
            let start = match fault {
                Some(fault) => prepared.with_native_raw_test_fault(fault).start(),
                None => prepared.start_with_test_supervisor_failure(),
            };
            let error = start.expect_err("injected native startup failure");
            let held = control.wait().unwrap();
            assert!(Arc::ptr_eq(error.report(), &held));
            assert!(!held.is_clean());
            let raw = held.native_raw_socks().unwrap();
            released(raw);
            assert_eq!(raw.snapshot.owner_panics, usize::from(fault.is_some()));
            no_dial(&sentinel, &platform);
            drop(TcpListener::bind(address).unwrap());
        }
        let Fixture {
            prepared,
            reservation,
            sentinel,
            address,
            platform,
        } = Fixture::new(version, false);
        let held = prepared.control();
        let error = prepared.start().expect_err("occupied SOCKS listener");
        assert!(Arc::ptr_eq(error.report(), &held.wait().unwrap()));
        let raw = error.report().native_raw_socks().unwrap();
        assert_eq!(raw.exit_error, Some(io::ErrorKind::AddrInUse));
        released(raw);
        no_dial(&sentinel, &platform);
        assert!(TcpListener::bind(address).is_err());
        drop(reservation);
        drop(TcpListener::bind(address).unwrap());
    }
}

#[test]
fn a_native_session_panic_preserves_an_authenticated_xhttp_sibling() {
    for version in ["h1", "h2"] {
        let Fixture {
            prepared,
            reservation,
            sentinel,
            address,
            platform,
        } = Fixture::new(version, true);
        drop(reservation);
        let owner = prepared
            .with_native_raw_test_fault(RawCoreTestFault::SessionPanic(2))
            .start()
            .unwrap();
        let control = owner.control();
        let mut sibling = TcpStream::connect(address).unwrap();
        bounded(&sibling);
        sibling.write_all(&[5, 1, 2]).unwrap();
        read_bytes(&mut sibling, &[5, 2]);
        sibling.write_all(&[1, 1, b'u', 1, b'p']).unwrap();
        read_bytes(&mut sibling, &[1, 0]);
        wait_for(&control, |s| s.active == 1 && s.handshakes == 1);
        let mut doomed = TcpStream::connect(address).unwrap();
        bounded(&doomed);
        assert_eq!(doomed.read(&mut [0]).unwrap(), 0);
        wait_for(&control, |s| {
            s.task_panics == 1 && s.active == 1 && s.handshakes == 1
        });
        sibling
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 2, 0, 7])
            .unwrap();
        let mut reply = [0; 10];
        sibling.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..2], &[5, 2]);
        assert_eq!(sibling.read(&mut [0]).unwrap(), 0);
        wait_for(&control, |s| s.tasks_joined == 2);
        let report = owner.shutdown().unwrap();
        let raw = report.native_raw_socks().unwrap();
        released(raw);
        assert!(!report.is_clean());
        assert_eq!(
            (
                raw.snapshot.task_panics,
                raw.snapshot.owner_panics,
                raw.snapshot.reports_completed,
                raw.snapshot.blocked
            ),
            (1, 0, 1, 1)
        );
        let records = control.drain_native_raw_socks_sessions();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, 1);
        assert_eq!(records[0].peer_addr, sibling.local_addr().unwrap());
        no_dial(&sentinel, &platform);
        drop(TcpListener::bind(address).unwrap());
    }
}

#[test]
fn saturated_xhttp_socks_handshakes_wait_for_the_original_permit() {
    for version in ["h1", "h2"] {
        let Fixture {
            prepared,
            reservation,
            sentinel,
            address,
            platform,
        } = Fixture::new(version, false);
        drop(reservation);
        let owner = prepared.start().unwrap();
        let control = owner.control();
        let mut held = Vec::new();
        for _ in 0..4 {
            let mut socket = TcpStream::connect(address).unwrap();
            bounded(&socket);
            socket.write_all(&[5, 1, 0]).unwrap();
            read_bytes(&mut socket, &[5, 0]);
            held.push(socket);
        }
        wait_for(&control, |s| s.handshakes == 4 && s.active == 4);
        let mut waiting = TcpStream::connect(address).unwrap();
        waiting.write_all(&[5, 1, 0]).unwrap();
        waiting
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(
            matches!(waiting.read(&mut [0]),Err(e) if matches!(e.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock))
        );
        let state = control.native_raw_socks_snapshot().unwrap();
        assert_eq!(
            (
                state.accepted,
                state.active,
                state.handshakes,
                state.frontend_tasks
            ),
            (4, 4, 4, 4)
        );
        held.pop().unwrap().shutdown(Shutdown::Both).unwrap();
        bounded(&waiting);
        read_bytes(&mut waiting, &[5, 0]);
        wait_for(&control, |s| s.accepted == 5 && s.handshakes == 4);
        let report = owner.shutdown().unwrap();
        assert!(Arc::ptr_eq(&report, &control.shutdown_and_wait().unwrap()));
        let raw = report.native_raw_socks().unwrap();
        released(raw);
        assert_eq!(
            (raw.snapshot.accepted, raw.snapshot.handshake_permits_peak),
            (5, 4)
        );
        assert!(raw.snapshot.active_permits_peak <= 8 && raw.snapshot.frontend_task_peak <= 8);
        assert_eq!(
            (raw.snapshot.cancelled, raw.snapshot.session_errors),
            (4, 1)
        );
        no_dial(&sentinel, &platform);
        drop((held, waiting));
        drop(TcpListener::bind(address).unwrap());
    }
}

#[test]
fn dropping_a_running_xhttp_core_keeps_terminal_metadata_and_releases_the_live_socket() {
    for version in ["h1", "h2"] {
        let Fixture {
            prepared,
            reservation,
            sentinel,
            address,
            platform,
        } = Fixture::new(version, false);
        let control = prepared.control();
        drop(reservation);
        let owner = prepared.start().unwrap();
        let mut socket = TcpStream::connect(address).unwrap();
        bounded(&socket);
        socket.write_all(&[5]).unwrap();
        wait_for(&control, |s| s.active == 1 && s.handshakes == 1);
        drop(owner);
        let first = control.wait().unwrap();
        assert!(Arc::ptr_eq(&first, &control.shutdown_and_wait().unwrap()));
        released(first.native_raw_socks().unwrap());
        assert_eq!(first.native_raw_socks().unwrap().snapshot.cancelled, 1);
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        no_dial(&sentinel, &platform);
        drop(TcpListener::bind(address).unwrap());
    }
}
