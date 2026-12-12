// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, PreparedCorePlan, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

mod runner_compat;

const POLL: Duration = Duration::from_millis(5);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENCY: usize = 4_096;

/// Bench-specific options taking a value, mirrored from `Args::parse` so the
/// standard libtest argument extractor can forward them untouched.
const BENCH_VALUE_OPTIONS: &[&str] = &["--concurrency", "--rounds", "--warmup", "--payload-bytes"];

#[derive(Clone, Copy, Debug)]
struct Args {
    concurrency: usize,
    rounds: usize,
    warmup: usize,
    payload_bytes: usize,
}

impl Args {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut parsed = Self {
            concurrency: 1,
            rounds: 3,
            warmup: 1,
            payload_bytes: 1_024,
        };
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            let target = match argument.as_str() {
                "--concurrency" => &mut parsed.concurrency,
                "--rounds" => &mut parsed.rounds,
                "--warmup" => &mut parsed.warmup,
                "--payload-bytes" => &mut parsed.payload_bytes,
                _ => return Err(format!("unknown argument: {argument}")),
            };
            let value = arguments
                .next()
                .ok_or_else(|| format!("missing value after {argument}"))?;
            *target = value
                .parse::<usize>()
                .map_err(|_| format!("invalid integer for {argument}: {value}"))?;
        }
        if parsed.concurrency == 0 || parsed.concurrency > MAX_CONCURRENCY {
            return Err(format!(
                "concurrency must be in 1..={MAX_CONCURRENCY}, got {}",
                parsed.concurrency
            ));
        }
        if parsed.rounds == 0 {
            return Err("rounds must be non-zero".to_owned());
        }
        if parsed.payload_bytes == 0 || parsed.payload_bytes > 1024 * 1024 {
            return Err(format!(
                "payload bytes must be in 1..=1048576, got {}",
                parsed.payload_bytes
            ));
        }
        Ok(parsed)
    }
}

#[derive(Clone, Copy)]
struct LiteralOnlyResolver;

impl Resolver for LiteralOnlyResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "foundation benchmark resolver accepts literal IPs only",
        ))
    }
}

#[derive(Clone, Copy, Debug)]
struct ClientSuccess {
    connect: Duration,
    total: Duration,
    bytes: usize,
}

type ClientResult = Result<ClientSuccess, &'static str>;

#[derive(Debug)]
struct RoundResult {
    elapsed: Duration,
    successes: Vec<ClientSuccess>,
    failures: BTreeMap<&'static str, usize>,
}

fn main() {
    let raw_arguments: Vec<String> = std::env::args().skip(1).collect();
    let (standard, bench_arguments) =
        runner_compat::extract(&raw_arguments, BENCH_VALUE_OPTIONS, false).unwrap_or_else(
            |error| {
                eprintln!("foundation-concurrency argument error: {error}");
                std::process::exit(2);
            },
        );
    if standard.list {
        runner_compat::print_listing(&["foundation_concurrency"], &standard);
        return;
    }
    let args = Args::parse(&bench_arguments).unwrap_or_else(|error| {
        eprintln!("foundation-concurrency argument error: {error}");
        std::process::exit(2);
    });
    let mut target = EchoTarget::spawn().unwrap_or_else(|error| {
        eprintln!("foundation-concurrency target startup failed: {error}");
        std::process::exit(3);
    });
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap_or_else(|error| {
        eprintln!("foundation-concurrency SOCKS reservation failed: {error}");
        std::process::exit(4);
    });
    let socks_address = reservation.local_addr().unwrap_or_else(|error| {
        eprintln!("foundation-concurrency SOCKS address failed: {error}");
        std::process::exit(5);
    });
    let prepared = prepare_core(socks_address, args.concurrency).unwrap_or_else(|error| {
        eprintln!("foundation-concurrency Core preparation failed: {error}");
        std::process::exit(6);
    });
    drop(reservation);
    let core = prepared.start().unwrap_or_else(|error| {
        eprintln!("foundation-concurrency Core startup failed: {error}");
        std::process::exit(7);
    });
    let socks_address = core.listener_addrs()[0];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap_or_else(|error| {
            eprintln!("foundation-concurrency client runtime failed: {error}");
            std::process::exit(8);
        });
    let payload: Arc<[u8]> = vec![0x5a; args.payload_bytes].into();

    println!(
        "FOUNDATION_CONCURRENCY_START|concurrency={}|warmup={}|rounds={}|payload_bytes={}|client_runtime_threads=1|target_threads=1",
        args.concurrency, args.warmup, args.rounds, args.payload_bytes
    );
    for index in 0..args.warmup {
        let result = runtime.block_on(run_round(
            socks_address,
            target.address(),
            Arc::clone(&payload),
            args.concurrency,
        ));
        print_round("warmup", index + 1, args, &result);
    }
    for index in 0..args.rounds {
        let result = runtime.block_on(run_round(
            socks_address,
            target.address(),
            Arc::clone(&payload),
            args.concurrency,
        ));
        print_round("measure", index + 1, args, &result);
    }
    drop(runtime);

    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while target.active() != 0 && Instant::now() < drain_deadline {
        thread::sleep(POLL);
    }
    thread::sleep(Duration::from_millis(25));
    finish(args, socks_address, core, &mut target);
}

async fn run_round(
    socks_address: SocketAddr,
    target_address: SocketAddr,
    payload: Arc<[u8]>,
    concurrency: usize,
) -> RoundResult {
    let barrier = Arc::new(tokio::sync::Barrier::new(concurrency + 1));
    let mut tasks = JoinSet::new();
    for _ in 0..concurrency {
        let barrier = Arc::clone(&barrier);
        let payload = Arc::clone(&payload);
        tasks.spawn(async move {
            barrier.wait().await;
            run_client(socks_address, target_address, payload).await
        });
    }
    let started = Instant::now();
    barrier.wait().await;
    let mut successes = Vec::with_capacity(concurrency);
    let mut failures = BTreeMap::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(success)) => successes.push(success),
            Ok(Err(category)) => {
                *failures.entry(category).or_insert(0) += 1;
            }
            Err(_) => {
                *failures.entry("client-task-panic").or_insert(0) += 1;
            }
        }
    }
    RoundResult {
        elapsed: started.elapsed(),
        successes,
        failures,
    }
}

async fn run_client(
    socks_address: SocketAddr,
    target_address: SocketAddr,
    payload: Arc<[u8]>,
) -> ClientResult {
    let SocketAddr::V4(target) = target_address else {
        return Err("non-ipv4-target");
    };
    let started = Instant::now();
    let mut client = await_io(
        timeout(CLIENT_IO_TIMEOUT, TokioTcpStream::connect(socks_address)),
        "connect-timeout",
        "connect-io",
    )
    .await?;
    let _ = client.set_nodelay(true);
    let mut request = Vec::with_capacity(13 + payload.len());
    request.extend_from_slice(&[5, 1, 0, 5, 1, 0, 1]);
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(&payload);
    await_io(
        timeout(CLIENT_IO_TIMEOUT, client.write_all(&request)),
        "request-timeout",
        "request-io",
    )
    .await?;
    let mut method = [0_u8; 2];
    await_io(
        timeout(CLIENT_IO_TIMEOUT, client.read_exact(&mut method)),
        "method-timeout",
        "method-io",
    )
    .await?;
    if method != [5, 0] {
        return Err("method-rejected");
    }
    let mut reply = [0_u8; 10];
    await_io(
        timeout(CLIENT_IO_TIMEOUT, client.read_exact(&mut reply)),
        "reply-timeout",
        "reply-io",
    )
    .await?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err("connect-rejected");
    }
    let connect = started.elapsed();
    await_io(
        timeout(CLIENT_IO_TIMEOUT, client.shutdown()),
        "half-close-timeout",
        "half-close-io",
    )
    .await?;
    let mut echoed = Vec::with_capacity(payload.len());
    await_io(
        timeout(CLIENT_IO_TIMEOUT, client.read_to_end(&mut echoed)),
        "response-timeout",
        "response-io",
    )
    .await?;
    if echoed.as_slice() != payload.as_ref() {
        return Err("payload-mismatch");
    }
    Ok(ClientSuccess {
        connect,
        total: started.elapsed(),
        bytes: echoed.len(),
    })
}

async fn await_io<T>(
    future: impl Future<Output = Result<io::Result<T>, tokio::time::error::Elapsed>>,
    timeout_category: &'static str,
    io_category: &'static str,
) -> Result<T, &'static str> {
    match future.await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(io_category),
        Err(_) => Err(timeout_category),
    }
}

fn print_round(phase: &str, round: usize, args: Args, result: &RoundResult) {
    let mut connect = result
        .successes
        .iter()
        .map(|success| success.connect.as_micros())
        .collect::<Vec<_>>();
    let mut total = result
        .successes
        .iter()
        .map(|success| success.total.as_micros())
        .collect::<Vec<_>>();
    connect.sort_unstable();
    total.sort_unstable();
    let successful_bytes = result
        .successes
        .iter()
        .map(|success| success.bytes)
        .sum::<usize>();
    let elapsed_micros = result.elapsed.as_micros().max(1);
    let sessions_per_second_milli =
        (result.successes.len() as u128).saturating_mul(1_000_000_000) / elapsed_micros;
    let application_mib_per_second_milli =
        (successful_bytes as u128).saturating_mul(2_000_000_000) / elapsed_micros / (1024 * 1024);
    println!(
        "FOUNDATION_CONCURRENCY_ROUND|phase={phase}|round={round}|concurrency={}|success={}|failure={}|elapsed_us={}|sessions_per_second_milli={sessions_per_second_milli}|application_mib_per_second_milli={application_mib_per_second_milli}|connect_p50_us={}|connect_p95_us={}|connect_p99_us={}|total_p50_us={}|total_p95_us={}|total_p99_us={}|failures={}",
        args.concurrency,
        result.successes.len(),
        args.concurrency.saturating_sub(result.successes.len()),
        result.elapsed.as_micros(),
        percentile(&connect, 50),
        percentile(&connect, 95),
        percentile(&connect, 99),
        percentile(&total, 50),
        percentile(&total, 95),
        percentile(&total, 99),
        format_failures(&result.failures),
    );
}

fn percentile(sorted: &[u128], percentile: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = sorted.len().saturating_mul(percentile).saturating_add(99) / 100;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn format_failures(failures: &BTreeMap<&'static str, usize>) -> String {
    if failures.is_empty() {
        return "none".to_owned();
    }
    failures
        .iter()
        .map(|(category, count)| format!("{category}:{count}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn prepare_core(address: SocketAddr, concurrency: usize) -> Result<PreparedCorePlan, String> {
    let plan = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},
            "inbound":[{{
                "tag":"local","protocol":"socks",
                "listen":{{"address":"{}","port":{}}},
                "settings":{{"versions":["5"],"udpRelay":false}}
            }}],
            "outbound":[{{"tag":"out","protocol":"direct"}}],
            "route":{{"final":"out"}}
        }}"#,
        address.ip(),
        address.port()
    ))
    .map_err(|error| error.to_string())?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    CoreInstanceBuilder::new(
        plan,
        LiteralOnlyResolver,
        FirstAddress,
        platform,
        core_policy(concurrency)?,
    )
    .prepare()
    .map_err(|error| error.to_string())
}

fn core_policy(concurrency: usize) -> Result<CoreHostPolicy, String> {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(20), POLL)
        .map_err(|error| error.to_string())?;
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), POLL)
        .map_err(|error| error.to_string())?;
    let listener =
        SocksListenerPolicy::new(concurrency, concurrency, POLL, SHUTDOWN_TIMEOUT, session)
            .map_err(|error| error.to_string())?;
    CoreHostPolicy::new(1, listener, POLL, POLL, SHUTDOWN_TIMEOUT)
        .map_err(|error| error.to_string())
}

fn finish(args: Args, socks_address: SocketAddr, core: CoreInstance, target: &mut EchoTarget) {
    let shutdown_started = Instant::now();
    let report = core.shutdown();
    let shutdown_elapsed = shutdown_started.elapsed();
    let (core_clean, core_shutdown_us, core_bound_exceeded, listener_line) = match report {
        Ok(report) => {
            let listener_line = report.listeners().first().map_or_else(
                || "listener=missing".to_owned(),
                |listener| {
                    let run = listener.report();
                    let counters = run.report();
                    format!(
                        "termination={:?}|accepted={}|started={}|completed={}|blocked={}|cancelled={}|failed={}|panicked={}|backpressure={}|accept_closed_races={}|peak_pending={}|peak_active={}|remaining_pending={}|remaining_active={}|listener_bound_exceeded={}",
                        run.termination(),
                        counters.accepted(),
                        counters.handshakes_started(),
                        counters.completed(),
                        counters.blocked(),
                        counters.cancelled(),
                        counters.failed(),
                        counters.panicked(),
                        counters.backpressure_events(),
                        counters.accept_closed_races(),
                        counters.peak_pending(),
                        counters.peak_active(),
                        counters.pending(),
                        counters.active(),
                        run.shutdown_bound_exceeded(),
                    )
                },
            );
            (
                report.is_clean(),
                report.shutdown_duration().as_micros(),
                report.shutdown_bound_exceeded(),
                listener_line,
            )
        }
        Err(error) => (
            false,
            shutdown_elapsed.as_micros(),
            true,
            format!("listener=unavailable|core_wait_error={error}"),
        ),
    };
    let socks_rebind = TcpListener::bind(socks_address).is_ok();
    let target_report = target.shutdown();
    println!(
        "FOUNDATION_CONCURRENCY_FINAL|concurrency={}|core_clean={core_clean}|shutdown_wall_us={}|core_shutdown_us={core_shutdown_us}|core_bound_exceeded={core_bound_exceeded}|socks_rebind={socks_rebind}|{}|target_accepted={}|target_completed={}|target_failed={}|target_forced_closed={}|target_peak_active={}|target_remaining_active={}|target_rebind={}",
        args.concurrency,
        shutdown_elapsed.as_micros(),
        listener_line,
        target_report.accepted,
        target_report.completed,
        target_report.failed,
        target_report.forced_closed,
        target_report.peak_active,
        target.active(),
        target_report.rebound,
    );
}

#[derive(Clone, Copy, Debug, Default)]
struct EchoTargetReport {
    accepted: usize,
    completed: usize,
    failed: usize,
    forced_closed: usize,
    peak_active: usize,
    rebound: bool,
}

struct EchoTarget {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    worker: Option<thread::JoinHandle<io::Result<EchoTargetReport>>>,
}

impl EchoTarget {
    fn spawn() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let worker_stop = Arc::clone(&stop);
        let worker_active = Arc::clone(&active);
        let worker = thread::Builder::new()
            .name("foundation-echo-target".to_owned())
            .spawn(move || run_echo_target(&listener, &worker_stop, &worker_active))?;
        Ok(Self {
            address,
            stop,
            active,
            worker: Some(worker),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn shutdown(&mut self) -> EchoTargetReport {
        self.stop.store(true, Ordering::Release);
        let mut report = self
            .worker
            .take()
            .and_then(|worker| worker.join().ok())
            .and_then(Result::ok)
            .unwrap_or_default();
        self.active.store(0, Ordering::Release);
        report.rebound = TcpListener::bind(self.address).is_ok();
        report
    }
}

impl Drop for EchoTarget {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = self.shutdown();
        }
    }
}

struct EchoConnection {
    socket: TcpStream,
    payload: Vec<u8>,
    read_done: bool,
    written: usize,
}

impl EchoConnection {
    fn new(socket: TcpStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let _ = socket.set_nodelay(true);
        Ok(Self {
            socket,
            payload: Vec::new(),
            read_done: false,
            written: 0,
        })
    }

    fn service(&mut self) -> io::Result<bool> {
        if !self.read_done {
            let mut buffer = [0_u8; 16 * 1024];
            loop {
                match self.socket.read(&mut buffer) {
                    Ok(0) => {
                        self.read_done = true;
                        break;
                    }
                    Ok(read) => self.payload.extend_from_slice(&buffer[..read]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
        }
        if self.read_done {
            while self.written < self.payload.len() {
                match self.socket.write(&self.payload[self.written..]) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(written) => self.written += written,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                    Err(error) => return Err(error),
                }
            }
            let _ = self.socket.shutdown(Shutdown::Write);
            return Ok(true);
        }
        Ok(false)
    }
}

fn run_echo_target(
    listener: &TcpListener,
    stop: &AtomicBool,
    active: &AtomicUsize,
) -> io::Result<EchoTargetReport> {
    let mut report = EchoTargetReport::default();
    let mut connections = Vec::<EchoConnection>::new();
    loop {
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    if stop.load(Ordering::Acquire) {
                        drop(socket);
                        break;
                    }
                    match EchoConnection::new(socket) {
                        Ok(connection) => {
                            report.accepted = report.accepted.saturating_add(1);
                            connections.push(connection);
                            report.peak_active = report.peak_active.max(connections.len());
                        }
                        Err(_) => report.failed = report.failed.saturating_add(1),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        let mut index = 0;
        while index < connections.len() {
            match connections[index].service() {
                Ok(true) => {
                    connections.swap_remove(index);
                    report.completed = report.completed.saturating_add(1);
                }
                Ok(false) => index += 1,
                Err(_) => {
                    connections.swap_remove(index);
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }
        active.store(connections.len(), Ordering::Release);
        report.peak_active = report.peak_active.max(connections.len());
        if stop.load(Ordering::Acquire) {
            report.forced_closed = connections.len();
            connections.clear();
            active.store(0, Ordering::Release);
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(report)
}
