// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real configured DNS outcomes and source-driven route-result admission.
use super::super::network_notifications::EventSource;
use super::*;
use std::net::UdpSocket;
use std::sync::mpsc;

const DNS_DOMAIN: &str = "business.dns.mixed.invalid";
const LATE_DOMAIN: &str = "late.route.mixed.invalid";
type DnsGate = (mpsc::SyncSender<()>, mpsc::Receiver<()>);

enum Answer {
    Address,
    Empty,
    Failure,
    Silent,
    Held(Option<DnsGate>),
}

struct WireDns {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    owner: Option<JoinHandle<()>>,
}

impl WireDns {
    fn start(mut answer: Answer) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let seen = queries.clone();
        let stopped = stop.clone();
        let owner = thread::spawn(move || {
            let mut late_reset_observed = false;
            while !stopped.load(Ordering::Acquire) {
                let mut bytes = [0; 4096];
                let (length, peer) = match socket.recv_from(&mut bytes) {
                    Ok(value) => value,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(error)
                        if cfg!(windows)
                            && error.raw_os_error() == Some(10054)
                            && matches!(answer, Answer::Held(None))
                            && !late_reset_observed =>
                    {
                        // This fixture deliberately sends one late UDP answer
                        // after its client's socket has been cancelled. Winsock
                        // may report the resulting ICMP on the next recv_from.
                        // Only that one known late-answer reset is recoverable;
                        // every other error still fails this DNS fixture.
                        late_reset_observed = true;
                        eprintln!("MIXED_DNS_FIXTURE late_answer_icmp_reset=10054 continued=true");
                        continue;
                    }
                    Err(error) => panic!("wire DNS recv: {error}"),
                };
                seen.fetch_add(1, Ordering::AcqRel);
                let query = &bytes[..length];
                assert!(length >= 17);
                let mut cursor = 12;
                let mut labels = Vec::new();
                while query[cursor] != 0 {
                    let label = usize::from(query[cursor]);
                    cursor += 1;
                    labels.push(std::str::from_utf8(&query[cursor..cursor + label]).unwrap());
                    cursor += label;
                }
                let name = labels.join(".");
                assert!(
                    matches!(name.as_str(), DNS_DOMAIN | LATE_DOMAIN),
                    "unexpected configured DNS name {name}"
                );
                cursor += 1;
                assert_eq!(
                    &query[cursor..cursor + 4],
                    &[0, 1, 0, 1],
                    "UseIPv4 emits exactly one A question"
                );
                if matches!(answer, Answer::Silent) {
                    continue;
                }
                if let Answer::Held(gate) = &mut answer
                    && let Some((started, release)) = gate.take()
                {
                    started.send(()).unwrap();
                    if release.recv_timeout(BOUND).is_err() {
                        return;
                    }
                }
                let is_address = matches!(answer, Answer::Address | Answer::Held(_));
                let mut response = query.to_vec();
                response[2..4].copy_from_slice(
                    &if matches!(answer, Answer::Failure) {
                        0x8182_u16
                    } else {
                        0x8180_u16
                    }
                    .to_be_bytes(),
                );
                response[6..8].copy_from_slice(&u16::from(is_address).to_be_bytes());
                response[8..12].fill(0);
                if is_address {
                    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                    response.extend_from_slice(&60_u32.to_be_bytes());
                    response.extend_from_slice(&[0, 4, 127, 0, 0, 1]);
                }
                socket.send_to(&response, peer).unwrap();
            }
        });
        Self {
            address,
            queries,
            stop,
            owner: Some(owner),
        }
    }

    fn held() -> (Self, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (started, seen) = mpsc::sync_channel(1);
        let (release, held) = mpsc::sync_channel(1);
        (
            Self::start(Answer::Held(Some((started, held)))),
            seen,
            release,
        )
    }

    fn count(&self) -> usize {
        self.queries.load(Ordering::Acquire)
    }
}

impl Drop for WireDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(owner) = self.owner.take() {
            let result = owner.join();
            if !thread::panicking() {
                result.unwrap();
            }
        }
        assert!(
            UdpSocket::bind(self.address).is_ok(),
            "DNS fixture socket retained"
        );
    }
}

fn configured_value(
    address: SocketAddr,
    raw: SocketAddr,
    dns: SocketAddr,
    strategy: &str,
) -> Value {
    let mut value = mixed_value(address, raw, None);
    value["dns"] = json!({
        "ipStrategy": "ipv4Only",
        "resolvers": [{
            "tag": "wire",
            "type": "udp",
            "server": {"address": dns.ip().to_string(), "port": dns.port()},
            "timeoutSecs": 1,
            "retries": 0
        }],
        "final": "wire"
    });
    value["outbound"][0]["dial"] = json!({"domainResolver": "wire"});
    let mut rules = Vec::new();
    if strategy == "IPOnDemand" {
        rules.push(json!({"action": {"type": "resolve", "resolver": "wire", "overrideDest": true}}));
    }
    rules.push(json!({
        "when": {"all": [{"domain": [DNS_DOMAIN, LATE_DOMAIN]}, {"dstIp": ["127.0.0.1/32"]}]},
        "action": {"type": "route", "outbound": "direct"}
    }));
    rules.push(json!({
        "when": {"domain": [DNS_DOMAIN, LATE_DOMAIN]},
        "action": {"type": "route", "outbound": "direct"}
    }));
    rules.push(json!({"action": {"type": "reject"}}));
    value["route"] = json!({"rules": rules});
    value
}

fn begin_connect(address: SocketAddr, domain: &str, port: u16) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).unwrap();
    socket
}

fn no_success(mut socket: TcpStream) {
    let mut reply = Vec::new();
    match socket.read_to_end(&mut reply) {
        Ok(_) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("failed DNS request did not terminate: {other:?}"),
    }
    assert!(
        reply.is_empty() || reply.len() >= 2 && reply[0] == 5 && reply[1] != 0,
        "failed DNS request published SOCKS success: {reply:?}"
    );
}

fn finish_outcomes(
    core: CoreInstance,
    expected: usize,
) -> (Arc<CoreRunReport>, Vec<CoreNativeRawSocksSessionRecord>) {
    let release_probe = ListenerReleaseProbe::capture(core.listener_addrs()[0]);
    finish_outcomes_with_probe(core, expected, release_probe)
}

fn finish_outcomes_with_probe(
    core: CoreInstance,
    expected: usize,
    release_probe: ListenerReleaseProbe,
) -> (Arc<CoreRunReport>, Vec<CoreNativeRawSocksSessionRecord>) {
    let control = core.control();
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let state = raw.snapshot;
    assert_eq!(state.tasks_started, expected);
    assert_eq!(state.tasks_started, state.tasks_joined);
    assert_eq!(
        (
            state.active,
            state.handshakes,
            state.raw_io,
            state.sockets,
            state.reserved_active,
            state.reserved_handshakes,
            state.worker_threads,
            state.task_panics,
            state.tasks_aborted
        ),
        (0, 0, 0, 0, 0, 0, 0, 0, 0)
    );
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    release_probe.assert_released("mixed dns client");
    eprintln!("MIXED_DNS_TERMINAL report={report:?} records={records:?}");
    (report, records)
}

fn dispatch_failure(record: &CoreNativeRawSocksSessionRecord, expected: TcpDispatchError) {
    assert_eq!(
        record.report.result,
        Err(RawSessionFailure::Frontend(
            AsyncSocksSessionError::Session(SocksSessionError::Dispatch(expected))
        )),
        "{record:?}"
    );
}

fn configured_start(value: &Value, listener: TcpListener) -> CoreInstance {
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .unwrap();
    drop(listener);
    prepared.start().unwrap()
}

#[test]
fn mixed_dns_configured_success_repeats_share_cache_and_route_direct_one_lookup() {
    let dns = WireDns::start(Answer::Address);
    let raw = reservation();
    let listener = reservation();
    let address = listener.local_addr().unwrap();
    let core = configured_start(
        &configured_value(
            address,
            raw.local_addr().unwrap(),
            dns.address,
            "IPOnDemand",
        ),
        listener,
    );
    mixed_exchange(address, DNS_DOMAIN, 67);
    mixed_exchange(address, DNS_DOMAIN, 71);
    wait_client(&core.control(), 2);
    let (report, records) = finish_outcomes(core, 2);
    let network = report.configured_network().unwrap();
    assert_eq!(
        network.commands_admitted(),
        2,
        "one memoized lookup per actual request"
    );
    assert_eq!(network.lookups_succeeded(), 2);
    assert_eq!(network.cache_inserts(), 1);
    assert_eq!(network.cache_hits(), 1);
    assert_eq!(network.udp_queries(), 1);
    assert_eq!(dns.count(), 1);
    assert!(records.iter().all(
        |record| record.report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    ));
}

#[test]
fn mixed_dns_no_answer_failure_and_timeout_do_not_connect_or_keep_resources() {
    for (answer, expected, timed_out) in [
        (Answer::Empty, TcpDispatchError::DnsNoAddress, false),
        (Answer::Failure, TcpDispatchError::DnsFailure, false),
        (Answer::Silent, TcpDispatchError::DnsFailure, true),
    ] {
        let dns = WireDns::start(answer);
        let raw = reservation();
        let target = reservation();
        let listener = reservation();
        let address = listener.local_addr().unwrap();
        let core = configured_start(
            &configured_value(address, raw.local_addr().unwrap(), dns.address, "AsIs"),
            listener,
        );
        let request = begin_connect(address, DNS_DOMAIN, target.local_addr().unwrap().port());
        no_success(request);
        wait_client(&core.control(), 1);
        let (report, records) = finish_outcomes(core, 1);
        dispatch_failure(&records[0], expected);
        let network = report.configured_network().unwrap();
        assert_eq!(network.lookups_failed(), 1);
        assert_eq!(network.cache_inserts(), 0);
        assert_eq!(network.udp_queries(), 1);
        assert_eq!(network.timeouts(), usize::from(timed_out));
        assert_eq!(dns.count(), 1);
        target.set_nonblocking(true).unwrap();
        assert_eq!(
            target.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn mixed_dns_cancelled_late_answer_does_not_warm_cache_and_next_request_recovers() {
    let (dns, seen, release) = WireDns::held();
    let raw = reservation();
    let target = reservation();
    let listener = reservation();
    let address = listener.local_addr().unwrap();
    let mut value = configured_value(address, raw.local_addr().unwrap(), dns.address, "AsIs");
    value["dns"]["resolvers"][0]["timeoutSecs"] = json!(10);
    let core = configured_start(&value, listener);
    let request = begin_connect(address, DNS_DOMAIN, target.local_addr().unwrap().port());
    seen.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    no_success(request);
    wait_client(&core.control(), 1);
    release.send(()).unwrap();
    mixed_exchange(address, DNS_DOMAIN, 73);
    wait_client(&core.control(), 2);
    let (report, records) = finish_outcomes(core, 2);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(
        records[1].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let network = report.configured_network().unwrap();
    assert_eq!(network.cancelled(), 1);
    assert_eq!(network.cache_inserts(), 1);
    assert_eq!(network.udp_queries(), 2);
    assert_eq!(dns.count(), 2);
    target.set_nonblocking(true).unwrap();
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn mixed_scope_configured_route_answer_cannot_publish_after_resolver_view_change() {
    let (dns, seen, release) = WireDns::held();
    let raw = reservation();
    let target = reservation();
    let listener = reservation();
    let address = listener.local_addr().unwrap();
    let mut value = configured_value(
        address,
        raw.local_addr().unwrap(),
        dns.address,
        "IPOnDemand",
    );
    value["dns"]["resolvers"][0]["timeoutSecs"] = json!(10);
    let source = EventSource::new(1);
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .with_network_notifications(source.clone())
    .prepare()
    .unwrap();
    let authority = prepared.network_authority();
    drop(listener);
    let core = prepared.start().unwrap();
    let request = begin_connect(address, LATE_DOMAIN, target.local_addr().unwrap().port());
    seen.recv_timeout(BOUND).unwrap();
    let scope = authority.resolver_scope();
    source.emit(&authority, 1, &[1, 2, 3], 2);
    assert_ne!(scope, authority.resolver_scope());
    release.send(()).unwrap();
    no_success(request);
    wait_client(&core.control(), 1);
    mixed_exchange(address, LATE_DOMAIN, 79);
    wait_client(&core.control(), 2);
    let control = core.control();
    let (report, records) = finish_outcomes(core, 2);
    dispatch_failure(
        &records[0],
        TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(
            NetworkAdmissionError::StaleResolverScope,
        )),
    );
    assert_eq!(
        records[1].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let network = report.configured_network().unwrap();
    assert_eq!(
        network.cache_inserts(),
        1,
        "old-view answer must not warm the new-view cache"
    );
    assert_eq!(network.udp_queries(), 2);
    assert_eq!(dns.count(), 2);
    assert!(control.network_monitor_status().unwrap().worker_joined);
    target.set_nonblocking(true).unwrap();
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

struct HeldRoute {
    calls: Arc<AtomicUsize>,
    gate: Mutex<Option<DnsGate>>,
}

impl Resolver for HeldRoute {
    fn lookup(&self, name: &DomainName, query: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(name.as_str(), LATE_DOMAIN);
        assert_eq!(query, ResolveQuery::BOTH);
        self.calls.fetch_add(1, Ordering::AcqRel);
        if let Some((started, release)) = self.gate.lock().unwrap().take() {
            started.send(()).unwrap();
            release.recv_timeout(BOUND).unwrap();
        }
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the same actual Core validates a late routing scope against Direct, RAW, and a current reusable gRPC parent"
)]
fn mixed_scope_legacy_late_route_cannot_connect_direct_raw_or_admit_current_grpc_parent() {
    for selected in ["direct", "raw", "grpc"] {
        let raw_listener = reservation();
        let raw_address = raw_listener.local_addr().unwrap();
        let mut raw_value = raw_server_value(raw_address);
        raw_value["dns"]["resolvers"][0]["settings"]["entries"][LATE_DOMAIN] = json!("127.0.0.1");
        raw_value["route"]["rules"][0]["when"]["domain"] = json!([RAW_DOMAIN, LATE_DOMAIN]);
        let raw_server = raw_server(&raw_value, raw_listener);
        let grpc_listener = reservation();
        let grpc_address = grpc_listener.local_addr().unwrap();
        let mut grpc_value = server_value(grpc_address);
        grpc_value["dns"]["resolvers"][0]["settings"]["entries"][LATE_DOMAIN] = json!("127.0.0.1");
        grpc_value["route"]["rules"][0]["when"]["domain"] = json!([TARGET_DOMAIN, LATE_DOMAIN]);
        let grpc_server = start_server(&grpc_value, grpc_listener);
        let target = reservation();
        let listener = reservation();
        let address = listener.local_addr().unwrap();
        let mut value = mixed_value(address, raw_address, Some(grpc_address));
        value["route"] = json!({
            "rules": [
                {"when": {"domain": [TARGET_DOMAIN]}, "action": {"type": "route", "outbound": "grpc"}},
                {"action": {"type": "resolve", "overrideDest": selected == "direct"}},
                {"when": {"all": [{"domain": [LATE_DOMAIN]}, {"dstIp": ["127.0.0.1/32"]}]}, "action": {"type": "route", "outbound": selected}},
                {"action": {"type": "reject"}}
            ]
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let (started, seen) = mpsc::sync_channel(1);
        let (release, held) = mpsc::sync_channel(1);
        let source = EventSource::new(1);
        let prepared = CoreInstanceBuilder::new(
            parse_native_config_json(&value.to_string()).unwrap(),
            HeldRoute {
                calls: calls.clone(),
                gate: Mutex::new(Some((started, held))),
            },
            FirstAddress,
            platform(),
            policy(),
        )
        .with_network_notifications(source.clone())
        .prepare()
        .unwrap();
        let authority = prepared.network_authority();
        drop(listener);
        let core = prepared.start().unwrap();
        mixed_exchange(address, TARGET_DOMAIN, 83);
        let request = begin_connect(address, LATE_DOMAIN, target.local_addr().unwrap().port());
        seen.recv_timeout(BOUND).unwrap();
        source.emit(&authority, 1, &[1, 2, 3], 2);
        // A new request creates a valid parent in the new resolver scope while
        // the old route answer remains held. The late route may not borrow it.
        mixed_exchange(address, TARGET_DOMAIN, 89);
        assert_eq!(
            core.control()
                .native_raw_socks_snapshot()
                .unwrap()
                .grpc
                .unwrap()
                .streams_opened,
            2
        );
        release.send(()).unwrap();
        no_success(request);
        wait_client(&core.control(), 3);
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(
            raw_server
                .control()
                .native_vless_server_snapshot()
                .unwrap()
                .accepted,
            0
        );
        assert_eq!(
            core.control()
                .native_raw_socks_snapshot()
                .unwrap()
                .grpc
                .unwrap()
                .streams_opened,
            2,
            "late route admitted RPC HEADERS into a current parent"
        );
        target.set_nonblocking(true).unwrap();
        assert_eq!(
            target.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        mixed_exchange(address, LATE_DOMAIN, 97);
        wait_client(&core.control(), 4);
        assert_eq!(calls.load(Ordering::Acquire), 2);
        let control = core.control();
        let (_report, records) = finish_outcomes(core, 4);
        let failure = records
            .iter()
            .find(|record| record.report.result.is_err())
            .expect("late route failure retained");
        dispatch_failure(
            failure,
            TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope,
            )),
        );
        assert!(control.network_monitor_status().unwrap().worker_joined);
        finish_raw_server(raw_server, usize::from(selected == "raw"));
        let expected_grpc = 2 + usize::from(selected == "grpc");
        finish_server(grpc_server, expected_grpc, expected_grpc);
        eprintln!(
            "MIXED_LATE_ROUTE selected={selected} calls={} source={:?}",
            calls.load(Ordering::Acquire),
            authority.snapshot()
        );
    }
}

fn live_target(reverse: bool) -> (Target, mpsc::Receiver<IpAddr>, mpsc::Receiver<()>) {
    let (peer, peers) = mpsc::sync_channel(1);
    let (closed, closure) = mpsc::sync_channel(1);
    let target = Target::script(move |mut socket| {
        peer.send(socket.peer_addr().unwrap().ip()).unwrap();
        let mut bytes = [0; 128];
        loop {
            match socket.read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => {
                    if socket.write_all(&bytes[..count]).is_err() {
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    break;
                }
                other => panic!("live target did not reach bounded EOF/cancellation: {other:?}"),
            }
        }
        closed.send(()).unwrap();
        if reverse {
            let _ = socket.write_all(b"tail");
        }
        let _ = socket.shutdown(Shutdown::Write);
    });
    (target, peers, closure)
}

fn live_echo(socket: &mut TcpStream, data: &[u8]) {
    socket.write_all(data).unwrap();
    let mut actual = vec![0; data.len()];
    socket.read_exact(&mut actual).unwrap();
    assert_eq!(actual, data);
}

fn disconnected(socket: &mut TcpStream) {
    match socket.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            ) => {}
        other => {
            panic!("removed address did not abort actual stream before Core shutdown: {other:?}")
        }
    }
}

fn finish_live(mut socket: TcpStream, closed: &mpsc::Receiver<()>, target: Target) {
    live_echo(&mut socket, b"healthy-after-removal");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"tail");
    closed.recv_timeout(BOUND).unwrap();
    target.join();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one source transaction checks each new NativeRaw Direct/RAW owner against address-scoped cancellation and an independent Core"
)]
fn mixed_scope_native_direct_raw_keep_valid_old_address_and_retire_only_removed_binding() {
    let raw_listener = reservation();
    let raw_address = raw_listener.local_addr().unwrap();
    let raw_server = raw_server(&raw_server_value(raw_address), raw_listener);
    let probe = super::super::network_notifications::SourceProbe::start(raw_address);
    let listener = reservation();
    let address = listener.local_addr().unwrap();
    let value = mixed_value(address, probe.address(), None);
    let source = EventSource::new(2);
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        NoLocalDns,
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .with_network_notifications(source.clone())
    .prepare()
    .unwrap();
    let authority = prepared.network_authority();
    drop(listener);
    let core = prepared.start().unwrap();
    let (direct_old_target, direct_old_peer, direct_old_closed) = live_target(false);
    let mut direct_old = connect_mixed(address, "127.0.0.1", direct_old_target.address.port(), 0);
    let (raw_old_target, raw_old_peer, raw_old_closed) = live_target(false);
    let mut raw_old = connect_mixed(address, RAW_DOMAIN, raw_old_target.address.port(), 0);
    live_echo(&mut direct_old, b"direct-old-bound-2");
    live_echo(&mut raw_old, b"raw-old-bound-2");
    assert_eq!(
        raw_old_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        direct_old_peer.recv_timeout(BOUND).unwrap(),
        "127.0.0.2".parse::<IpAddr>().unwrap()
    );
    probe.selected(2);

    let other_listener = reservation();
    let other_address = other_listener.local_addr().unwrap();
    let mut other_value = value.clone();
    other_value["inbound"][0]["listen"]["port"] = json!(other_address.port());
    let other_source = EventSource::new(3);
    let other_prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&other_value.to_string()).unwrap(),
        NoLocalDns,
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .with_network_notifications(other_source)
    .prepare()
    .unwrap();
    let other_authority = other_prepared.network_authority();
    drop(other_listener);
    let other = other_prepared.start().unwrap();
    let (other_target, other_peer, other_closed) = live_target(true);
    let mut other_stream =
        connect_mixed(other_address, "127.0.0.1", other_target.address.port(), 0);
    live_echo(&mut other_stream, b"other-instance-3");
    assert_eq!(
        other_peer.recv_timeout(BOUND).unwrap(),
        "127.0.0.3".parse::<IpAddr>().unwrap()
    );

    source.emit_addresses(&authority, &[1, 2]);
    live_echo(&mut direct_old, b"direct-old-address-still-valid");
    live_echo(&mut raw_old, b"raw-old-address-still-valid");
    let (direct_new_target, direct_new_peer, direct_new_closed) = live_target(true);
    let mut direct_new = connect_mixed(address, "127.0.0.1", direct_new_target.address.port(), 0);
    let (raw_new_target, raw_new_peer, raw_new_closed) = live_target(true);
    let mut raw_new = connect_mixed(address, RAW_DOMAIN, raw_new_target.address.port(), 0);
    live_echo(&mut direct_new, b"direct-new-bound-1");
    live_echo(&mut raw_new, b"raw-new-bound-1");
    assert_eq!(
        raw_new_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        direct_new_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    probe.selected(1);

    source.emit_addresses(&authority, &[1]);
    disconnected(&mut direct_old);
    disconnected(&mut raw_old);
    direct_old_closed.recv_timeout(BOUND).unwrap();
    raw_old_closed.recv_timeout(BOUND).unwrap();
    direct_old_target.join();
    raw_old_target.join();
    live_echo(&mut other_stream, b"other-survives-main-address-removal");
    finish_live(direct_new, &direct_new_closed, direct_new_target);
    finish_live(raw_new, &raw_new_closed, raw_new_target);
    wait_client(&core.control(), 4);
    let control = core.control();
    let (_report, records) = finish_outcomes(core, 4);
    assert_eq!(
        records
            .iter()
            .filter(|record| record.report.result
                == Ok(AsyncRawSocksSessionTermination::DirectionsClosed))
            .count(),
        2
    );
    assert!(control.network_monitor_status().unwrap().worker_joined);
    assert!(authority.snapshot().stopped);
    assert!(!other_authority.snapshot().stopped);
    live_echo(&mut other_stream, b"other-survives-main-Core-stop");
    finish_live(other_stream, &other_closed, other_target);
    wait_client(&other.control(), 1);
    let (_report, other_records) = finish_outcomes(other, 1);
    assert_eq!(
        other_records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    finish_raw_server(raw_server, 2);
    eprintln!(
        "MIXED_NATIVE_ADDRESS_MAIN={:?} OTHER={:?}",
        authority.snapshot(),
        other_authority.snapshot()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "each notification mode checks rollback and success on the same new configured native assembly branch"
)]
fn mixed_dns_configured_native_start_failure_rolls_back_and_repeated_stop_joins_once() {
    let dns = WireDns::start(Answer::Address);
    for notifications in [false, true] {
        let raw = reservation();
        let listener = reservation();
        let address = listener.local_addr().unwrap();
        let value = configured_value(
            address,
            raw.local_addr().unwrap(),
            dns.address,
            "IPOnDemand",
        );
        let source = EventSource::new(1);
        let builder = ConfiguredCoreInstanceBuilder::new(
            parse_native_config_json(&value.to_string()).unwrap(),
            FirstAddress,
            platform(),
            policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
        let prepared = if notifications {
            builder.with_network_notifications(source).prepare()
        } else {
            builder.prepare()
        }
        .unwrap();
        let authority = prepared.network_authority();
        let failed_control = prepared.control();
        // Retaining this exact listener makes the actual native bind fail after
        // network/notification owners have started; there is no synthetic fault.
        let error = prepared.start().unwrap_err();
        assert!(
            matches!(
                error.failure(),
                CoreStartFailure::NativeRawSocks {
                    kind: std::io::ErrorKind::AddrInUse
                }
            ),
            "{error:?}"
        );
        let failed = failed_control.wait().unwrap();
        assert!(Arc::ptr_eq(error.report(), &failed));
        assert_eq!(
            failed.terminal_state(),
            CoreLifecycleState::StartFailedRolledBack
        );
        assert!(failed.cleanup_failures().is_empty(), "{failed:?}");
        let network = failed
            .configured_network()
            .expect("DNS owner rollback report");
        assert_eq!(network.commands_admitted(), 0);
        assert_eq!(network.udp_queries(), 0);
        assert!(authority.snapshot().stopped);
        assert_eq!(
            authority.begin_candidate().unwrap_err(),
            NetworkAdmissionError::Stopped
        );
        if notifications {
            assert!(
                failed_control
                    .network_monitor_status()
                    .unwrap()
                    .worker_joined
            );
        } else {
            assert!(failed_control.network_monitor_status().is_none());
        }
        failed_control.request_shutdown();
        failed_control.request_shutdown();
        assert!(Arc::ptr_eq(
            &failed,
            &failed_control.shutdown_and_wait().unwrap()
        ));
        drop(listener);
        assert!(TcpListener::bind(address).is_ok());

        let listener = reservation();
        let address = listener.local_addr().unwrap();
        let value = configured_value(
            address,
            raw.local_addr().unwrap(),
            dns.address,
            "IPOnDemand",
        );
        let source = EventSource::new(1);
        let builder = ConfiguredCoreInstanceBuilder::new(
            parse_native_config_json(&value.to_string()).unwrap(),
            FirstAddress,
            platform(),
            policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
        let prepared = if notifications {
            builder.with_network_notifications(source).prepare()
        } else {
            builder.prepare()
        }
        .unwrap();
        let authority = prepared.network_authority();
        drop(listener);
        let core = prepared.start().unwrap();
        let control = core.control();
        assert_eq!(control.network_monitor_status().is_some(), notifications);
        mixed_exchange(address, DNS_DOMAIN, 101 + usize::from(notifications));
        wait_client(&control, 1);
        let release_probe = ListenerReleaseProbe::capture(core.listener_addrs()[0]);
        control.request_shutdown();
        control.request_shutdown();
        let (report, records) = finish_outcomes_with_probe(core, 1, release_probe);
        assert!(Arc::ptr_eq(&report, &control.shutdown_and_wait().unwrap()));
        assert_eq!(
            records[0].report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        let network = report.configured_network().unwrap();
        assert_eq!(network.commands_admitted(), 1);
        assert_eq!(network.lookups_succeeded(), 1);
        assert!(authority.snapshot().stopped);
        if notifications {
            assert!(control.network_monitor_status().unwrap().worker_joined);
        }
        eprintln!(
            "MIXED_CONFIGURED_NATIVE_LIFECYCLE notifications={notifications} failure={failed:?} success={report:?}"
        );
    }
    assert_eq!(dns.count(), 2);
}
