// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::hint::black_box;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use weneed_config_adapter::{SocksInboundPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, PreparedCorePlan, SocksHandshake,
    SocksHandshakePolicy, SocksHandshakeStep, SocksListenerPolicy, SocksSessionPolicy,
};

mod runner_compat;

const SAMPLE_COUNT: usize = 5;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(5);

/// Named measurement cases reported by `--list`, in execution order.
const BENCH_ENTRIES: &[&str] = &[
    "noauth_handshake",
    "password_handshake",
    "fragmented_parser",
    "local_direct_relay",
    "core_start_stop",
    "multi_connection_endpoint_admission",
];

#[derive(Clone, Copy)]
struct LiteralOnlyResolver;

impl Resolver for LiteralOnlyResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "benchmark resolver accepts literal IPs only",
        ))
    }
}

fn main() {
    let raw_arguments: Vec<String> = std::env::args().skip(1).collect();
    // This bench historically ignores unrecognized arguments, so extraction
    // permits unknown options; only the standard libtest surface is consumed.
    let (standard, _ignored) =
        runner_compat::extract(&raw_arguments, &[], true).unwrap_or_else(|error| {
            eprintln!("core-pipeline-micro argument error: {error}");
            std::process::exit(2);
        });
    if standard.list {
        runner_compat::print_listing(BENCH_ENTRIES, &standard);
        return;
    }

    let noauth_core = parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "tag":"noauth","protocol":"socks",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{"versions":["5"],"udpRelay":false}
            }],
            "outbound":[{"tag":"out","protocol":"direct"}],
            "route":{"final":"out"}
        }"#,
    )
    .expect("valid no-auth benchmark plan");
    let password_core = parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "tag":"password","protocol":"socks",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{
                    "versions":["5"],
                    "udpRelay":false,
                    "users":[{"username":"bench-user","password":"bench-pass"}]
                }
            }],
            "outbound":[{"tag":"out","protocol":"direct"}],
            "route":{"final":"out"}
        }"#,
    )
    .expect("valid password benchmark plan");
    let noauth = noauth_core.inbounds()[0].socks().expect("typed SOCKS plan");
    let password = password_core.inbounds()[0]
        .socks()
        .expect("typed SOCKS plan");
    let noauth_wire = noauth_handshake_bytes();
    let password_wire = password_handshake_bytes();

    measure_case("noauth_handshake", 50_000, 2_000, || {
        run_complete_handshake(noauth, &noauth_wire)
    });
    measure_case("password_handshake", 30_000, 1_000, || {
        run_complete_handshake(password, &password_wire)
    });
    measure_case("fragmented_parser", 20_000, 500, || {
        run_fragmented_handshake(noauth, &noauth_wire)
    });

    benchmark_local_direct_relay();
    benchmark_core_start_stop();
    benchmark_multi_connection_admission();
}

fn measure_case<F>(name: &str, iterations: usize, warmup: usize, mut operation: F)
where
    F: FnMut() -> u64,
{
    let mut checksum = 0_u64;
    for _ in 0..warmup {
        checksum = checksum.wrapping_add(black_box(operation()));
    }
    let mut samples = Vec::with_capacity(SAMPLE_COUNT);
    for _ in 0..SAMPLE_COUNT {
        let started = Instant::now();
        for _ in 0..iterations {
            checksum = checksum.wrapping_add(black_box(operation()));
        }
        samples.push(per_operation_nanos(started.elapsed(), iterations));
    }
    print_result(name, iterations, &mut samples, checksum);
}

fn measure_pre_timed_case<F>(name: &str, iterations: usize, warmup: usize, mut operation: F)
where
    F: FnMut() -> (Duration, u64),
{
    let mut checksum = 0_u64;
    for _ in 0..warmup {
        let (_, value) = operation();
        checksum = checksum.wrapping_add(black_box(value));
    }
    let mut samples = Vec::with_capacity(SAMPLE_COUNT);
    for _ in 0..SAMPLE_COUNT {
        let mut elapsed = Duration::ZERO;
        for _ in 0..iterations {
            let (duration, value) = operation();
            elapsed += duration;
            checksum = checksum.wrapping_add(black_box(value));
        }
        samples.push(per_operation_nanos(elapsed, iterations));
    }
    print_result(name, iterations, &mut samples, checksum);
}

fn per_operation_nanos(elapsed: Duration, iterations: usize) -> u128 {
    elapsed.as_nanos() / u128::try_from(iterations).expect("benchmark iteration count fits u128")
}

fn print_result(name: &str, iterations: usize, samples: &mut [u128], checksum: u64) {
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    println!(
        "core-bench|case={name}|samples={}|iterations={iterations}|median_ns_per_op={median}|min_ns_per_op={}|max_ns_per_op={}|checksum={checksum}",
        samples.len(),
        samples[0],
        samples[samples.len() - 1]
    );
    black_box(checksum);
}

fn noauth_handshake_bytes() -> Vec<u8> {
    let mut bytes = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187];
    bytes.extend_from_slice(b"pipeline");
    bytes
}

fn password_handshake_bytes() -> Vec<u8> {
    let mut bytes = vec![5, 1, 2, 1, 10];
    bytes.extend_from_slice(b"bench-user");
    bytes.push(10);
    bytes.extend_from_slice(b"bench-pass");
    bytes.extend_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, 1, 187]);
    bytes.extend_from_slice(b"pipeline");
    bytes
}

fn run_complete_handshake(plan: &SocksInboundPlan, wire: &[u8]) -> u64 {
    let mut handshake = SocksHandshake::new();
    handshake
        .feed(black_box(wire))
        .expect("valid handshake bytes");
    finish_handshake(&mut handshake, plan, 0)
}

fn run_fragmented_handshake(plan: &SocksInboundPlan, wire: &[u8]) -> u64 {
    let mut handshake = SocksHandshake::new();
    let mut checksum = 0_u64;
    for byte in black_box(wire) {
        handshake
            .feed(std::slice::from_ref(byte))
            .expect("valid fragmented handshake byte");
        loop {
            match handshake
                .advance(plan)
                .expect("valid fragmented transition")
            {
                SocksHandshakeStep::NeedInput { minimum } => {
                    checksum = checksum.wrapping_add(
                        u64::try_from(minimum).expect("SOCKS minimum length fits u64"),
                    );
                    break;
                }
                SocksHandshakeStep::Send(response) => {
                    checksum = checksum.wrapping_add(response_checksum(response.as_bytes()));
                    handshake
                        .response_written()
                        .expect("benchmark response is committed");
                }
                SocksHandshakeStep::Ready(pending) => {
                    return ready_checksum(&pending, checksum);
                }
                SocksHandshakeStep::Rejected(rejection) => {
                    panic!("benchmark handshake was unexpectedly rejected: {rejection:?}");
                }
            }
        }
    }
    panic!("fragmented benchmark did not complete the handshake")
}

fn finish_handshake(
    handshake: &mut SocksHandshake,
    plan: &SocksInboundPlan,
    mut checksum: u64,
) -> u64 {
    loop {
        match handshake.advance(plan).expect("valid benchmark transition") {
            SocksHandshakeStep::Send(response) => {
                checksum = checksum.wrapping_add(response_checksum(response.as_bytes()));
                handshake
                    .response_written()
                    .expect("benchmark response is committed");
            }
            SocksHandshakeStep::Ready(pending) => return ready_checksum(&pending, checksum),
            SocksHandshakeStep::NeedInput { minimum } => {
                panic!("complete benchmark handshake unexpectedly needs {minimum} bytes")
            }
            SocksHandshakeStep::Rejected(rejection) => {
                panic!("benchmark handshake was unexpectedly rejected: {rejection:?}")
            }
        }
    }
}

fn response_checksum(bytes: &[u8]) -> u64 {
    bytes.iter().copied().map(u64::from).sum()
}

fn ready_checksum(pending: &weneed_runtime::PendingSocksConnect, checksum: u64) -> u64 {
    checksum
        .wrapping_add(u64::from(pending.port()))
        .wrapping_add(
            u64::try_from(pending.initial_payload().len()).expect("payload length fits u64"),
        )
}

fn benchmark_local_direct_relay() {
    let mut target = EchoTarget::spawn();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve SOCKS port");
    let core = start_freedom_core(reservation);
    let socks_addr = core.listener_addrs()[0];
    let target_addr = target.addr();
    let payload = vec![0x5a; 16 * 1024];

    measure_case("local_direct_relay", 32, 4, || {
        u64::try_from(socks_round_trip(socks_addr, target_addr, &payload))
            .expect("relay length fits u64")
    });

    let report = core.shutdown().expect("Core relay benchmark shutdown");
    assert!(report.is_clean(), "{report:?}");
    let accepted = target.shutdown();
    assert_eq!(accepted, 4 + SAMPLE_COUNT * 32);
}

fn benchmark_core_start_stop() {
    measure_pre_timed_case("core_start_stop", 5, 1, || {
        let reservation =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve Core benchmark port");
        let address = reservation.local_addr().expect("reserved Core address");
        let prepared = prepare_core(
            address,
            true,
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        drop(reservation);
        let started = Instant::now();
        let core = prepared.start().expect("start benchmark Core");
        let report = core.shutdown().expect("stop benchmark Core");
        let elapsed = started.elapsed();
        assert!(report.is_clean(), "{report:?}");
        drop(TcpListener::bind(address).expect("rebind stopped Core address"));
        (elapsed, 1)
    });
}

fn benchmark_multi_connection_admission() {
    const BATCH: usize = 8;
    const ITERATIONS: usize = 4;
    const WARMUP: usize = 1;

    let mut target = EchoTarget::spawn();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve SOCKS port");
    let core = start_freedom_core(reservation);
    let socks_addr = core.listener_addrs()[0];
    let target_addr = target.addr();

    measure_case(
        "multi_connection_endpoint_admission",
        ITERATIONS,
        WARMUP,
        || run_connection_batch(socks_addr, target_addr, BATCH),
    );

    let report = core.shutdown().expect("Core admission benchmark shutdown");
    assert!(report.is_clean(), "{report:?}");
    let accepted = target.shutdown();
    assert_eq!(accepted, (WARMUP + SAMPLE_COUNT * ITERATIONS) * BATCH);
}

fn run_connection_batch(socks_addr: SocketAddr, target_addr: SocketAddr, count: usize) -> u64 {
    let start = Arc::new(Barrier::new(count + 1));
    let clients = (0..count)
        .map(|id| {
            let start = Arc::clone(&start);
            thread::spawn(move || {
                let payload = [u8::try_from(id).expect("batch id fits u8"); 64];
                start.wait();
                socks_round_trip(socks_addr, target_addr, &payload)
            })
        })
        .collect::<Vec<_>>();
    start.wait();
    clients.into_iter().fold(0_u64, |total, client| {
        total.wrapping_add(
            u64::try_from(client.join().expect("benchmark client joined"))
                .expect("relay length fits u64"),
        )
    })
}

fn start_freedom_core(reservation: TcpListener) -> CoreInstance {
    let address = reservation.local_addr().expect("reserved SOCKS address");
    let prepared = prepare_core(
        address,
        false,
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    drop(reservation);
    prepared.start().expect("start Freedom benchmark Core")
}

fn prepare_core(
    address: SocketAddr,
    reject_all: bool,
    coverage: PlatformNetworkCoverage,
) -> PreparedCorePlan {
    let route = if reject_all {
        r#"{"rules":[{"action":{"type":"reject"}}]}"#
    } else {
        r#"{"final":"out"}"#
    };
    let plan = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},
            "inbound":[{{
                "tag":"local","protocol":"socks",
                "listen":{{"address":"{}","port":{}}},
                "settings":{{"versions":["5"],"udpRelay":false}}
            }}],
            "outbound":[{{"tag":"out","protocol":"direct"}}],
            "route":{route}
        }}"#,
        address.ip(),
        address.port()
    ))
    .expect("valid benchmark Core configuration");
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
    CoreInstanceBuilder::new(
        plan,
        LiteralOnlyResolver,
        FirstAddress,
        platform,
        core_policy(),
    )
    .prepare()
    .expect("prepare benchmark Core")
}

fn core_policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), POLL)
        .expect("benchmark handshake policy");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(4), POLL)
        .expect("benchmark session policy");
    let listener = SocksListenerPolicy::new(32, 32, POLL, Duration::from_secs(3), session)
        .expect("benchmark listener policy");
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(4))
        .expect("benchmark Core policy")
}

fn socks_round_trip(listener: SocketAddr, target: SocketAddr, payload: &[u8]) -> usize {
    let SocketAddr::V4(target) = target else {
        panic!("benchmark target must be IPv4")
    };
    let mut client = TcpStream::connect(listener).expect("connect benchmark SOCKS listener");
    client
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("set benchmark read timeout");
    client
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("set benchmark write timeout");
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(payload);
    client
        .write_all(&request)
        .expect("write benchmark SOCKS request");
    let mut method = [0_u8; 2];
    client
        .read_exact(&mut method)
        .expect("read benchmark method reply");
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client
        .read_exact(&mut reply)
        .expect("read benchmark CONNECT reply");
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    client
        .shutdown(Shutdown::Write)
        .expect("half-close benchmark uplink");
    let mut echoed = Vec::with_capacity(payload.len());
    client
        .read_to_end(&mut echoed)
        .expect("read benchmark relay reply");
    assert_eq!(echoed, payload);
    echoed.len()
}

struct EchoTarget {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<io::Result<usize>>>,
}

impl EchoTarget {
    fn spawn() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo target");
        let address = listener.local_addr().expect("echo target address");
        listener
            .set_nonblocking(true)
            .expect("make echo target nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || run_echo_target(&listener, &worker_stop));
        Self {
            address,
            stop,
            worker: Some(worker),
        }
    }

    const fn addr(&self) -> SocketAddr {
        self.address
    }

    fn shutdown(&mut self) -> usize {
        self.stop.store(true, Ordering::Release);
        let _wake = TcpStream::connect(self.address);
        let worker = self.worker.take().expect("echo target worker is owned");
        let accepted = worker
            .join()
            .expect("echo target worker joined")
            .expect("echo target completed");
        drop(TcpListener::bind(self.address).expect("rebind echo target address"));
        accepted
    }
}

impl Drop for EchoTarget {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.stop.store(true, Ordering::Release);
            let _wake = TcpStream::connect(self.address);
            let _joined = worker.join();
        }
    }
}

fn run_echo_target(listener: &TcpListener, stop: &AtomicBool) -> io::Result<usize> {
    let mut accepted = 0_usize;
    let mut workers = Vec::new();
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match listener.accept() {
            Ok((socket, _)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                socket.set_nonblocking(false)?;
                accepted += 1;
                workers.push(thread::spawn(move || echo_one(socket)));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) => return Err(error),
        }
    }
    for worker in workers {
        worker
            .join()
            .map_err(|_| io::Error::other("echo target connection worker panicked"))??;
    }
    Ok(accepted)
}

fn echo_one(mut socket: TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut payload = Vec::new();
    socket.read_to_end(&mut payload)?;
    socket.write_all(&payload)?;
    socket.shutdown(Shutdown::Write)
}
