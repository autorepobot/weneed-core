// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::CoreInstanceBuilder;

struct CountResolver(Arc<AtomicUsize>);

impl Resolver for CountResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Err(ResolveError::failed(
            "unexpected lookup from a literal-only fixture",
        ))
    }
}

fn password(value: &[u8]) -> Vec<u8> {
    let mut req = vec![
        1,
        4,
        b'u',
        b's',
        b'e',
        b'r',
        u8::try_from(value.len()).unwrap(),
    ];
    req.extend_from_slice(value);
    req
}

fn credentials(cfg: &mut Value) {
    cfg["inbound"][0]["settings"]["users"] = json!([{"username":"user","password":"secret"}]);
}

fn client_socket(socks: SocketAddr) -> TcpStream {
    let socket = TcpStream::connect_timeout(&socks, WAIT).unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    socket
}

fn bytes(socket: &mut TcpStream, expected: &[u8]) {
    let mut buf = vec![0; expected.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, expected);
}

fn connect_request(port: u16) -> Vec<u8> {
    let mut result = vec![5, 1, 0, 1, 127, 0, 0, 1];
    result.extend_from_slice(&port.to_be_bytes());
    result
}

fn wait_sessions(control: &CoreControl, n: usize) {
    let until = Instant::now() + WAIT;
    loop {
        let state = control.native_raw_socks_snapshot().unwrap();
        if state.tasks_joined == n && state.reports_completed == n && state.active == 0 {
            break;
        }
        assert!(
            Instant::now() < until,
            "SOCKS retained a session: {state:?}"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn password_fragmentation_and_combined_pipeline_preserve_one_native_xhttp_session() {
    for version in ["h1", "h2"] {
        let (peer, address) = super::duplex::server(version);
        for combined in [false, true] {
            let (echo, delivered, target) = super::duplex::target(false);
            let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
            let socks = reservation.local_addr().unwrap();
            let mut cfg = super::duplex::client(version, address, socks);
            credentials(&mut cfg);
            let prepared = prepare_core(&cfg);
            drop(reservation);
            let owner = prepared.start().unwrap();
            let control = owner.control();
            let mut socket = client_socket(socks);
            let source = socket.local_addr().unwrap();
            let method = [5, 1, 2];
            let auth = password(b"secret");
            let request = connect_request(echo.port());
            if combined {
                socket
                    .write_all(&[method.as_slice(), &auth, &request, PAYLOAD].concat())
                    .unwrap();
                bytes(&mut socket, &[5, 2, 1, 0]);
            } else {
                for byte in method {
                    socket.write_all(&[byte]).unwrap();
                }
                bytes(&mut socket, &[5, 2]);
                for byte in auth {
                    socket.write_all(&[byte]).unwrap();
                }
                bytes(&mut socket, &[1, 0]);
                for byte in request {
                    socket.write_all(&[byte]).unwrap();
                }
            }
            let mut reply = [0; 10];
            socket.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            if !combined {
                assert_eq!(delivered.load(Ordering::Acquire), 0);
                socket.write_all(PAYLOAD).unwrap();
            }
            let mut body = Vec::new();
            socket.read_to_end(&mut body).unwrap();
            assert_eq!(body, REPLY);
            drop(socket);
            wait_sessions(&control, 1);
            let records = control.drain_native_raw_socks_sessions();
            let [record] = records.as_slice() else {
                panic!("expected one authenticated session")
            };
            assert_eq!(record.peer_addr, source);
            assert!(record.report.result.is_ok() && record.report.close_error.is_none());
            assert_eq!(
                record.report.connect_reply,
                Some(weneed_socks_wire::SocksReplyCode::Succeeded)
            );
            assert!(record.report.timings.method_reply.is_some());
            assert!(record.report.timings.password_reply.is_some());
            assert!(
                record
                    .report
                    .protocol_session_id
                    .as_deref()
                    .is_some_and(|id| !id.is_empty())
            );
            assert_eq!(
                record.report.counters.pipeline_committed,
                if combined { PAYLOAD.len() } else { 0 }
            );
            assert_eq!(
                record.report.counters.uplink.committed_bytes,
                PAYLOAD.len() as u64
            );
            assert_eq!(
                record.report.counters.downlink.committed_bytes,
                REPLY.len() as u64
            );
            let terminal = owner.shutdown().unwrap();
            assert!(terminal.is_clean(), "{terminal:?}");
            assert!(Arc::ptr_eq(
                &terminal,
                &control.shutdown_and_wait().unwrap()
            ));
            assert_eq!(terminal.dispatcher().established(), 1);
            target.join().unwrap();
            assert_eq!(delivered.load(Ordering::Acquire), PAYLOAD.len());
            drop(TcpListener::bind(socks).unwrap());
        }
        assert!(peer.shutdown().unwrap().is_clean());
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "authentication, command, and route rejection cases share one dial-observation fixture"
)]
fn auth_command_and_route_rejections_never_submit_a_prefix_or_dial() {
    for version in ["h1", "h2"] {
        let sentinel = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sentinel.set_nonblocking(true).unwrap();
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
        let socks = reservation.local_addr().unwrap();
        let mut cfg = super::duplex::client(version, sentinel.local_addr().unwrap(), socks);
        credentials(&mut cfg);
        cfg["route"]["rules"] = json!([{"when":{"dstPort":[7,80]},"action":{"type":"reject"}}]);
        let calls = Arc::<AtomicUsize>::default();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        let prepared = CoreInstanceBuilder::new(
            parse_native_config_json(&cfg.to_string()).unwrap(),
            CountResolver(Arc::clone(&calls)),
            FirstAddress,
            platform.clone(),
            host_policy(),
        )
        .prepare()
        .unwrap();
        drop(reservation);
        let owner = prepared.start().unwrap();
        let control = owner.control();
        let mut peers = BTreeSet::new();
        for case in [
            "method",
            "password",
            "command",
            "address-type",
            "domain",
            "ipv6",
            "ipv4",
        ] {
            let mut socket = client_socket(socks);
            assert!(peers.insert(socket.local_addr().unwrap()));
            if case == "method" {
                socket.write_all(&[5, 1, 0]).unwrap();
                bytes(&mut socket, &[5, 255]);
            } else {
                socket.write_all(&[5, 1, 2]).unwrap();
                bytes(&mut socket, &[5, 2]);
                if case == "password" {
                    socket
                        .write_all(
                            &[password(b"wrong"), connect_request(7), PAYLOAD.to_vec()].concat(),
                        )
                        .unwrap();
                    bytes(&mut socket, &[1, 1]);
                } else {
                    socket.write_all(&password(b"secret")).unwrap();
                    bytes(&mut socket, &[1, 0]);
                    let (mut req, code) = match case {
                        "command" => {
                            let mut b = connect_request(7);
                            b[1] = 9;
                            (b, 7)
                        }
                        "address-type" => (vec![5, 1, 0, 9], 8),
                        "domain" => {
                            let name = b"literal-only.invalid";
                            let mut b = vec![5, 1, 0, 3, u8::try_from(name.len()).unwrap()];
                            b.extend_from_slice(name);
                            b.extend_from_slice(&80u16.to_be_bytes());
                            (b, 2)
                        }
                        "ipv6" => {
                            let mut b = vec![5, 1, 0, 4];
                            b.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                            b.extend_from_slice(&80u16.to_be_bytes());
                            (b, 2)
                        }
                        _ => (connect_request(7), 2),
                    };
                    req.extend_from_slice(PAYLOAD);
                    socket.write_all(&req).unwrap();
                    let mut rep = [0; 10];
                    socket.read_exact(&mut rep).unwrap();
                    assert_eq!(&rep[..4], &[5, code, 0, 1], "{version} {case}");
                }
            }
            let mut extra = Vec::new();
            socket.read_to_end(&mut extra).unwrap();
            assert!(extra.is_empty(), "{case} trailing bytes");
        }
        wait_sessions(&control, peers.len());
        let records = control.drain_native_raw_socks_sessions();
        assert_eq!(records.len(), peers.len());
        assert_eq!(
            records.iter().map(|r| r.peer_addr).collect::<BTreeSet<_>>(),
            peers
        );
        assert!(
            records
                .iter()
                .all(|r| r.report.counters.pipeline_committed == 0
                    && r.report.protocol_session_id.is_none())
        );
        let terminal = owner.shutdown().unwrap();
        let native = terminal.native_raw_socks().unwrap();
        assert!(native.resource_cleanup_clean);
        assert_eq!(native.snapshot.blocked, 3);
        assert_eq!(native.snapshot.reports_completed, 7);
        assert_eq!(terminal.dispatcher().established(), 0);
        assert_eq!(platform.report().sockets_created(), 0);
        assert_eq!(calls.load(Ordering::Acquire), 0);
        assert_eq!(
            sentinel.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(TcpListener::bind(socks).unwrap());
    }
}

#[test]
fn xhttp_socks_reset_after_bidirectional_data_retires_only_the_failed_session() {
    use weneed_runtime::{
        AsyncSocksSessionError, RawSessionFailure, SocksRelayDirection, SocksRelayOperation,
        SocksSessionError,
    };
    for version in ["h1", "h2"] {
        let (peer, address) = super::duplex::server(version);
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
        let socks = reservation.local_addr().unwrap();
        let prepared = prepare_core(&super::duplex::client(version, address, socks));
        drop(reservation);
        let owner = prepared.start().unwrap();
        let control = owner.control();
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = target.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut connection, _) = target.accept().unwrap();
            connection.set_read_timeout(Some(WAIT)).unwrap();
            bytes(&mut connection, PAYLOAD);
            connection.write_all(REPLY).unwrap();
            connection.flush().unwrap();
            check_no_trailing(&mut connection);
        });
        let mut socket = client_socket(socks);
        let source = socket.local_addr().unwrap();
        socket.write_all(&[5, 1, 0]).unwrap();
        bytes(&mut socket, &[5, 0]);
        socket.write_all(&connect_request(port)).unwrap();
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        socket.write_all(PAYLOAD).unwrap();
        bytes(&mut socket, REPLY);
        socket2::SockRef::from(&socket)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        let reset_at = Instant::now();
        drop(socket);
        wait_sessions(&control, 1);
        let reports = control.drain_native_raw_socks_sessions();
        let [r] = reports.as_slice() else {
            panic!("expected one failed relay")
        };
        assert_eq!(r.peer_addr, source);
        assert!(
            matches!(
                r.report.result,
                Err(RawSessionFailure::Frontend(
                    AsyncSocksSessionError::Session(SocksSessionError::RelayIo {
                        direction: SocksRelayDirection::Uplink,
                        operation: SocksRelayOperation::Read,
                        kind: io::ErrorKind::ConnectionReset
                    })
                ))
            ),
            "{:?}",
            r.report.result
        );
        assert!(r.report.timings.cancellation_observed.is_none());
        assert!(r.report.close_error.is_none());
        assert!(r.admitted_at + r.report.timings.close_finished.unwrap() >= reset_at);
        assert_eq!(r.report.counters.connect_reply_bytes, 10);
        assert_eq!(
            r.report.counters.uplink.committed_bytes,
            PAYLOAD.len() as u64
        );
        assert_eq!(
            r.report.counters.downlink.committed_bytes,
            REPLY.len() as u64
        );
        let terminal = owner.shutdown().unwrap();
        assert!(terminal.native_raw_socks().unwrap().resource_cleanup_clean);
        assert_eq!(
            terminal.native_raw_socks().unwrap().snapshot.session_errors,
            1
        );
        echo.join().unwrap();
        assert!(peer.shutdown().unwrap().is_clean());
        drop(TcpListener::bind(socks).unwrap());
    }
}

#[test]
fn refused_physical_xhttp_connection_keeps_the_socks_prefix_local() {
    for version in ["h1", "h2"] {
        let remote = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = remote.local_addr().unwrap();
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
        let socks = reservation.local_addr().unwrap();
        let mut cfg = super::duplex::client(version, address, socks);
        cfg["general"]["connectionPolicy"] =
            json!({"connectTimeoutSecs":5,"handshakeTimeoutSecs":6});
        let prepared = prepare_core(&cfg);
        drop((reservation, remote));
        let owner = prepared.start().unwrap();
        let control = owner.control();
        let mut socket = client_socket(socks);
        let source = socket.local_addr().unwrap();
        socket
            .write_all(&[[5, 1, 0].as_slice(), &connect_request(7), PAYLOAD].concat())
            .unwrap();
        bytes(&mut socket, &[5, 0]);
        let mut rep = [0; 10];
        socket.read_exact(&mut rep).unwrap();
        let mapped = weneed_socks_wire::SocksReplyCode::GeneralFailure;
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        wait_sessions(&control, 1);
        let records = control.drain_native_raw_socks_sessions();
        let [r] = records.as_slice() else {
            panic!("one refusal")
        };
        assert_eq!(r.peer_addr, source);
        assert_eq!(
            &rep[..4],
            &[5, mapped as u8, 0, 1],
            "{:?}",
            r.report.io.first_failure
        );
        assert!(r.report.result.is_err());
        assert_eq!(r.report.connect_reply, Some(mapped));
        assert!(r.report.timings.upload_ready.is_none());
        let failure = r.report.io.first_failure.unwrap();
        assert!(
            matches!(
                failure.kind,
                weneed_protocols::vless_raw_state::VlessRawFailureKind::Platform(
                    weneed_runtime::PlatformNetworkError::Connect {
                        kind: weneed_runtime::PlatformIoErrorKind::ConnectionRefused
                    }
                )
            ),
            "{failure:?}"
        );
        assert_eq!(r.report.counters.pipeline_bytes, PAYLOAD.len());
        assert_eq!(r.report.counters.pipeline_committed, 0);
        assert_eq!(
            (
                r.report.counters.uplink.committed_bytes,
                r.report.counters.downlink.committed_bytes
            ),
            (0, 0)
        );
        let report = owner.shutdown().unwrap();
        assert_eq!(report.platform().connects_completed(), 0);
        assert!(report.platform().failures() > 0);
        assert!(report.native_raw_socks().unwrap().resource_cleanup_clean);
    }
}

#[test]
fn xhttp_establishment_deadline_remains_anchored_to_socks_admission() {
    for version in ["h1", "h2"] {
        let remote = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = remote.local_addr().unwrap();
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
        let socks = reservation.local_addr().unwrap();
        let mut cfg = super::duplex::client(version, address, socks);
        cfg["outbound"][0]["security"] =
            json!({"type":"tls","handshakeTimeoutSecs":5,"settings":{"serverName":"localhost"}});
        let prepared = prepare_core(&cfg);
        drop(reservation);
        let owner = prepared.start().unwrap();
        let control = owner.control();
        let mut socket = client_socket(socks);
        socket.write_all(&[5]).unwrap();
        let until = Instant::now() + WAIT;
        while control.native_raw_socks_snapshot().unwrap().handshakes != 1 {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_millis(240));
        socket.write_all(&[1, 0]).unwrap();
        bytes(&mut socket, &[5, 0]);
        thread::sleep(Duration::from_millis(360));
        socket
            .write_all(&[connect_request(7), PAYLOAD.to_vec()].concat())
            .unwrap();
        let remote_io = thread::spawn(move || {
            remote.set_nonblocking(true).unwrap();
            let (mut io, _) = loop {
                match remote.accept() {
                    Ok(pair) => break pair,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    other => panic!("client never reached the handshake: {other:?}"),
                }
            };
            io.set_nonblocking(false).unwrap();
            io.set_read_timeout(Some(WAIT)).unwrap();
            let mut wire = Vec::new();
            let end = io.read_to_end(&mut wire);
            assert!(
                end.is_ok()
                    || end.is_err_and(|e| matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ))
            );
            assert_eq!(wire.first(), Some(&22), "expected a real TLS ClientHello");
        });
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).unwrap();
        assert!(
            reply.is_empty()
                || (reply.len() == 10
                    && reply[0] == 5
                    && reply[1] == weneed_socks_wire::SocksReplyCode::TtlExpired as u8),
            "{reply:?}"
        );
        wait_sessions(&control, 1);
        let reports = control.drain_native_raw_socks_sessions();
        let [r] = reports.as_slice() else {
            panic!("expected one timeout")
        };
        assert!(r.report.result.is_err());
        assert!(r.report.timings.upload_ready.is_none());
        assert_eq!(r.report.counters.pipeline_committed, 0);
        let elapsed = r.report.timings.session_finished;
        // Configuration allows 2s total establishment, including the 600ms
        // already spent in the handshake. A rearmed dispatch timer would last 2.6s.
        assert!(
            elapsed >= Duration::from_millis(1850) && elapsed < Duration::from_millis(2450),
            "{version} {elapsed:?}"
        );
        let report = owner.shutdown().unwrap();
        assert!(report.native_raw_socks().unwrap().resource_cleanup_clean);
        remote_io.join().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "unknown-account fixture verifies SOCKS success bytes, zero target dials, EOF, and clean teardown"
)]
async fn an_unknown_vless_account_after_socks_success_never_emits_a_second_reply() {
    use weneed_routing_core::{Destination, DialError, Dialer};
    struct CountDial(Arc<AtomicUsize>);
    impl Dialer for CountDial {
        type Connection = TcpStream;
        fn dial(&self, _: &Destination) -> Result<Self::Connection, DialError> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Err(DialError::new("unverified account attempted a target dial"))
        }
    }
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
    let socks = reservation.local_addr().unwrap();
    let mut cfg = config(socks, &json!({"uuid":UUID}));
    let template = parse_native_config_json(&cfg.to_string()).unwrap();
    let peer = XhttpH1PacketApplicationRouter::spawn_endpoint(
        (Ipv4Addr::LOCALHOST, 0).into(),
        template.outbounds()[0].stream().unwrap().xhttp().unwrap(),
        H1ServerPolicy::default(),
    )
    .unwrap();
    cfg["outbound"][0]["server"]["port"] = json!(peer.local_address().port());
    let prepared = prepare_core(&cfg);
    drop(reservation);
    let owner = prepared.start().unwrap();
    let control = owner.control();
    let (success, accepted) = tokio::sync::oneshot::channel();
    let generator = tokio::task::spawn_blocking(move || {
        let mut socket = client_socket(socks);
        socket
            .write_all(&[[5, 1, 0].as_slice(), &connect_request(7)].concat())
            .unwrap();
        let mut reply = [0; 12];
        socket.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
        success
            .send((socket.local_addr().unwrap(), Instant::now()))
            .unwrap();
        let mut suffix = Vec::new();
        socket.read_to_end(&mut suffix).unwrap();
        assert_eq!(suffix, Vec::<u8>::new());
        Instant::now()
    });
    let app = tokio::time::timeout(WAIT, async {
        loop {
            if let Some(app) = peer.take_ready_vless_application().unwrap() {
                break app;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    let (source, committed) = tokio::time::timeout(WAIT, accepted).await.unwrap().unwrap();
    let conf = json!({"general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"vless","protocol":"vless","listen":{"address":"127.0.0.1","port":443},
            "settings":{"users":[{"uuid":"00000000-1111-2222-3333-444444444444"}]},"transport":{"type":"tcp"}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}});
    let conf = parse_native_config_json(&conf.to_string()).unwrap();
    let dns = Arc::<AtomicUsize>::default();
    let dials = Arc::<AtomicUsize>::default();
    let server = weneed_runtime::VlessTcpService::from_plans(
        &conf.inbounds()[0],
        conf.outbounds(),
        conf.routing(),
        CountResolver(Arc::clone(&dns)),
        CountDial(Arc::clone(&dials)),
        FirstAddress,
    )
    .unwrap();
    let released = Instant::now();
    let handler = Arc::new(server).handle_xhttp_h1_application(app).await;
    assert!(
        matches!(
            handler,
            Err(weneed_runtime::XhttpVlessApplicationError::Establish(
                weneed_runtime::PlainVlessTcpServiceError::Vless(
                    weneed_runtime::VlessRuntimeError::Session(
                        weneed_vless_session::SessionError::UnknownAccount
                    )
                )
            ))
        ),
        "{handler:?}"
    );
    let eof = generator.await.unwrap();
    assert!(committed <= released && released <= eof);
    assert_eq!(dns.load(Ordering::Acquire), 0);
    assert_eq!(dials.load(Ordering::Acquire), 0);
    wait_sessions(&control, 1);
    let rows = control.drain_native_raw_socks_sessions();
    let [r] = rows.as_slice() else {
        panic!("expected one native H1 record")
    };
    assert_eq!(r.peer_addr, source);
    assert!(r.report.result.is_err());
    assert_eq!(
        r.report.connect_reply,
        Some(weneed_socks_wire::SocksReplyCode::Succeeded)
    );
    assert_eq!(r.report.counters.connect_reply_bytes, 10);
    assert!(r.report.timings.upload_ready.is_some() && r.report.timings.connect_reply.is_some());
    assert!(r.report.io.response_validated_at.is_none());
    assert_eq!(r.report.counters.uplink.committed_bytes, 0);
    assert_eq!(r.report.counters.downlink.committed_bytes, 0);
    assert_eq!(
        r.report.io.first_failure.unwrap().phase,
        weneed_protocols::vless_raw_state::VlessRawPhase::ResponseHeader
    );
    assert!(
        owner
            .shutdown()
            .unwrap()
            .native_raw_socks()
            .unwrap()
            .resource_cleanup_clean
    );
    assert_eq!(peer.shutdown().unwrap().live_sessions(), 0);
}
