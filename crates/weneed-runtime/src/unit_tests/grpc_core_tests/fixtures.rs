// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned loopback targets and formal Core setup. No global DNS or listeners.
use super::*;

pub(super) const UUID: &str = "00000000-0000-0000-0000-000000000001";
pub(super) const TARGET_DOMAIN: &str = "grpc-target.invalid";
pub(super) const BOUND: Duration = Duration::from_secs(15);
pub(super) const HANDSHAKE_LIMIT: Duration = Duration::from_secs(8);

pub(super) struct NoLocalDns;
impl Resolver for NoLocalDns {
    fn lookup(&self, name: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("Core resolved a tunneled business domain outside its configuration: {name:?}");
    }
}

pub(super) fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(HANDSHAKE_LIMIT, poll).expect("SOCKS handshake policy");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, BOUND, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, BOUND)
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            max_connections: 1,
            max_streams_per_connection: 8,
            idle_retention: Duration::from_secs(30),
            ..GrpcCorePolicy::strict()
        })
}

pub(super) fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

pub(super) fn reservation() -> TcpListener {
    crate::test_ports::reserve_v4_tcp().unwrap()
}

pub(super) fn client_value(address: SocketAddr, server: SocketAddr, multi: bool) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[
            {"tag":"grpc","protocol":"vless",
                "server":{"address":server.ip().to_string(),"port":server.port()},
                "settings":{"uuid":UUID},
                "transport":{"type":"grpc","settings":{
                    "serviceName":if multi {"/GrpcCore/Batched"} else {"/GrpcCore/Upload"},"multiMode":multi,
                    "authority":"authority.grpc-core.invalid","userAgent":"grpc-core-acceptance"}}}
        ],
        "route":{
            "rules":[
                {"when":{"domain":[TARGET_DOMAIN]},"action":{"type":"route","outbound":"grpc"}},
                {"action":{"type":"reject"}}
            ]
        }
    })
}

pub(super) fn server_value(address: SocketAddr) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"grpc-server","protocol":"vless",
            "listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"users":[{"uuid":UUID}]},
            "transport":{"type":"grpc","settings":{"serviceName":"/GrpcCore/Upload|Batched"}}}],
        "outbound":[
            {"tag":"direct","protocol":"direct","dial":{"domainResolver":"hosts"}}
        ],
        "dns":{
            "resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{TARGET_DOMAIN:"127.0.0.1"}}}],
            "final":"hosts"
        },
        "route":{
            "rules":[
                {"when":{"domain":[TARGET_DOMAIN]},"action":{"type":"route","outbound":"direct"}},
                {"action":{"type":"reject"}}
            ]
        }
    })
}

pub(super) fn start_client(value: &Value, listener: TcpListener) -> CoreInstance {
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy())
        .prepare()
        .unwrap();
    assert!(prepared.control().native_raw_socks_snapshot().is_none());
    drop(listener);
    prepared.start().unwrap()
}

pub(super) fn start_server(value: &Value, listener: TcpListener) -> CoreInstance {
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), policy())
        .prepare()
        .unwrap();
    assert!(prepared.control().native_vless_server_snapshot().is_none());
    drop(listener);
    prepared.start().unwrap()
}

pub(super) struct Pair {
    pub client: CoreInstance,
    pub server: CoreInstance,
}

impl Pair {
    pub fn plain(multi: bool) -> Self {
        let listener = reservation();
        let server = start_server(&server_value(listener.local_addr().unwrap()), listener);
        let listener = reservation();
        let client = start_client(
            &client_value(
                listener.local_addr().unwrap(),
                server.listener_addrs()[0],
                multi,
            ),
            listener,
        );
        Self { client, server }
    }
}

pub(super) fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}

pub(super) fn socks_connect(address: SocketAddr, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let started = Instant::now();
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(
        &header[..3],
        &[5, 0, 0],
        "SOCKS connect failed after {:?}: {header:?}",
        started.elapsed(),
    );
    let tail = match header[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0];
            socket.read_exact(&mut length).unwrap();
            usize::from(length[0]) + 2
        }
        other => panic!("invalid SOCKS address type {other}"),
    };
    socket.read_exact(&mut vec![0; tail]).unwrap();
    socket
}

pub(super) fn payload(length: usize, salt: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 31 + salt) % 251).unwrap())
        .collect()
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

pub(super) fn expect_eof(socket: &mut TcpStream) {
    let mut byte = [0];
    assert_eq!(
        socket.read(&mut byte).unwrap(),
        0,
        "unexpected business suffix"
    );
}

pub(super) struct ListenerReleaseProbe {
    address: SocketAddr,
    #[cfg(target_os = "linux")]
    inode: u64,
}

impl ListenerReleaseProbe {
    pub(super) fn capture(address: SocketAddr) -> Self {
        #[cfg(target_os = "linux")]
        let inode = {
            let inodes = tcp_listener_inodes(address);
            let [inode] = inodes.as_slice() else {
                panic!("expected one TCP listener at {address}, got inodes {inodes:?}");
            };
            assert!(
                owns_socket(*inode),
                "listener {address} (inode {inode}) is not owned by the test process",
            );
            *inode
        };
        Self {
            address,
            #[cfg(target_os = "linux")]
            inode,
        }
    }

    pub(super) fn assert_released(&self, label: &str) {
        #[cfg(target_os = "linux")]
        {
            let inode = self.inode;
            assert!(
                !tcp_listener_inodes(self.address).contains(&inode),
                "{label} listener {} is still listening (inode {inode})",
                self.address,
            );
            assert!(
                !owns_socket(inode),
                "{label} listener {} still has an open descriptor (inode {inode})",
                self.address,
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut last_error = match TcpListener::bind(self.address) {
                Ok(_rebound) => return,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => error,
                Err(error) => {
                    panic!("{label} listener {} retained: {error:?}", self.address);
                }
            };
            // On non-Linux hosts under parallel test execution, another test may
            // transiently allocate this ephemeral port (as a client port or brief
            // listener) in the gap between shutdown and rebind. Retry up to `BOUND`
            // and, on FreeBSD, accept kernel confirmation that no listener remains.
            let deadline = std::time::Instant::now() + BOUND;
            while std::time::Instant::now() < deadline {
                #[cfg(target_os = "freebsd")]
                if freebsd_listener_present(self.address) == Some(false) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
                match TcpListener::bind(self.address) {
                    Ok(_rebound) => return,
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        last_error = error;
                    }
                    Err(error) => {
                        panic!("{label} listener {} retained: {error:?}", self.address);
                    }
                }
            }
            panic!(
                "{label} listener {} retained after {BOUND:?}: {last_error:?}",
                self.address,
            );
        }
    }
}

#[cfg(target_os = "freebsd")]
fn freebsd_listener_present(address: SocketAddr) -> Option<bool> {
    let port = address.port().to_string();
    let output = std::process::Command::new("sockstat")
        .args(["-4", "-l", "-P", "tcp", "-p", &port])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let header = lines.next()?;
    if !header.contains("LOCAL") {
        return None;
    }
    let exact = address.to_string();
    let wildcard = format!("*:{port}");
    let present = lines.any(|line| {
        line.split_ascii_whitespace()
            .any(|field| field == exact || field == wildcard)
    });
    Some(present)
}

#[cfg(target_os = "linux")]
fn tcp_listener_inodes(address: SocketAddr) -> Vec<u64> {
    let SocketAddr::V4(address) = address else {
        panic!("gRPC test fixture requires an IPv4 loopback listener: {address}");
    };
    let ip = u32::from_ne_bytes(address.ip().octets());
    let endpoint = format!("{ip:08X}:{:04X}", address.port());
    std::fs::read_to_string("/proc/self/net/tcp")
        .expect("read Linux TCP socket table")
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if fields.get(1) != Some(&endpoint.as_str()) || fields.get(3) != Some(&"0A") {
                return None;
            }
            Some(fields[9].parse().expect("parse TCP listener inode"))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn owns_socket(inode: u64) -> bool {
    let link = format!("socket:[{inode}]");
    std::fs::read_dir("/proc/self/fd")
        .expect("read test process file descriptors")
        .any(|entry| {
            let entry = entry.expect("read file descriptor directory entry");
            match std::fs::read_link(entry.path()) {
                Ok(target) => target.as_os_str() == link.as_str(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => panic!("read file descriptor {}: {error}", entry.path().display()),
            }
        })
}

pub(super) struct Target {
    pub address: SocketAddr,
    release_probe: ListenerReleaseProbe,
    stop: Arc<AtomicBool>,
    active: Arc<Mutex<Option<TcpStream>>>,
    owner: Option<JoinHandle<()>>,
}

impl Target {
    pub fn after_upload_eof(upload: Vec<u8>, download: Vec<u8>) -> Self {
        Self::on_reserved(reservation(), upload, download)
    }

    pub fn on_reserved(listener: TcpListener, upload: Vec<u8>, download: Vec<u8>) -> Self {
        Self::script_on(listener, move |socket| {
            Self::reply_after_eof(socket, &upload, &download, Vec::new());
        })
    }

    pub fn reply_after_eof(
        mut socket: TcpStream,
        upload: &[u8],
        download: &[u8],
        mut received: Vec<u8>,
    ) {
        let remaining = upload.len().checked_sub(received.len()).expect("upload prefix");
        (&mut socket)
            .take(u64::try_from(remaining + 1).expect("bounded payload"))
            .read_to_end(&mut received)
            .expect("read upload through EOF");
        assert_eq!(received, upload, "target requires exact upload followed by EOF");
        socket.write_all(download).expect("send reply");
        socket.shutdown(Shutdown::Write).expect("finish reply");
        eprintln!(
            "GRPC_TARGET upload_len={} upload_sha256={} download_len={} download_sha256={} upload_eof_before_reply=true",
            received.len(),
            sha256(&received),
            download.len(),
            sha256(download)
        );
    }

    pub fn script(run: impl FnOnce(TcpStream) + Send + 'static) -> Self {
        Self::script_on(reservation(), run)
    }

    pub fn script_on(listener: TcpListener, run: impl FnOnce(TcpStream) + Send + 'static) -> Self {
        let address = listener.local_addr().unwrap();
        let release_probe = ListenerReleaseProbe::capture(address);
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(None));
        let thread_stop = Arc::clone(&stop);
        let thread_active = Arc::clone(&active);
        let owner = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + BOUND;
            loop {
                if thread_stop.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((socket, _)) => {
                        bounded(&socket);
                        *thread_active.lock().unwrap() = Some(socket.try_clone().unwrap());
                        run(socket);
                        *thread_active.lock().unwrap() = None;
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "target accept deadline");
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("target accept: {error}"),
                }
            }
        });
        Self {
            address,
            release_probe,
            stop,
            active,
            owner: Some(owner),
        }
    }

    pub fn join(mut self) {
        self.owner.take().unwrap().join().unwrap();
        self.release_probe.assert_released("target");
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(socket) = self.active.lock().unwrap().as_ref() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

pub(super) fn exchange(client: SocketAddr, target: SocketAddr, salt: usize) {
    let upload = payload(70_003, salt);
    let download = payload(79_111, salt + 1);
    let mut socket = socks_connect(client, target, &upload[..57]);
    socket.write_all(&upload[57..]).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut received = vec![0; download.len()];
    socket.read_exact(&mut received).unwrap();
    assert_eq!(received, download);
    expect_eof(&mut socket);
    eprintln!(
        "GRPC_CLIENT upload_len={} upload_sha256={} download_len={} download_sha256={} finish_upload_before_response=true",
        upload.len(),
        sha256(&upload),
        received.len(),
        sha256(&received)
    );
}

pub(super) fn wait_client(control: &CoreControl, expected: usize) -> CoreNativeRawSocksSnapshot {
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control.native_raw_socks_snapshot().unwrap();
        if snapshot.tasks_joined >= expected {
            return snapshot;
        }
        assert!(Instant::now() < deadline, "client drain: {snapshot:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn finish_client(
    core: CoreInstance,
    expected: usize,
    cancelled: usize,
) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    wait_client(&control, expected);
    let release_probe = ListenerReleaseProbe::capture(core.listener_addrs()[0]);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
    assert_eq!(
        (
            raw.snapshot.task_panics,
            raw.snapshot.tasks_aborted,
            raw.snapshot.active,
            raw.snapshot.raw_io,
            raw.snapshot.worker_threads
        ),
        (0, 0, 0, 0, 0)
    );
    let grpc = raw.snapshot.grpc.expect("actual gRPC client counters");
    assert_eq!(grpc.streams_opened, expected, "{grpc:?}");
    assert_eq!(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission
        ),
        (0, 0, 0)
    );
    assert_eq!(
        grpc.parent_tasks_started, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert_eq!(
        grpc.parent_tasks_finished, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    let cancelled_records = records
        .iter()
        .filter(|record| record.report.result == Ok(AsyncRawSocksSessionTermination::Cancelled))
        .count();
    assert_eq!(cancelled_records, cancelled, "{records:?}");
    for record in records
        .iter()
        .filter(|record| record.report.result != Ok(AsyncRawSocksSessionTermination::Cancelled))
    {
        assert_eq!(
            record.report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            "{record:?}"
        );
        assert!(record.report.close_error.is_none(), "{record:?}");
        assert!(record.report.io.first_failure.is_none(), "{record:?}");
        assert!(
            matches!(
                record.report.upload_end,
                Some(VlessRawUploadEnd::GrpcRequestEndStream { .. })
            ),
            "{record:?}"
        );
    }
    eprintln!("GRPC_CLIENT_TERMINAL grpc={grpc:?} reports={records:?}");
    release_probe.assert_released("client");
    records
}

pub(super) fn finish_server(
    core: CoreInstance,
    requests: usize,
    healthy: usize,
) -> RawServerAsyncSnapshot {
    let control = core.control();
    let release_probe = ListenerReleaseProbe::capture(core.listener_addrs()[0]);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC server report missing: {report:?}");
    };
    assert_eq!(grpc.requests_received, requests, "{grpc:?}");
    assert_eq!(grpc.requests_rejected, 0, "{grpc:?}");
    assert_eq!(
        (
            grpc.parents_active,
            grpc.parent_handshakes_active,
            grpc.queued_rpcs,
            grpc.parent_task_panics
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        grpc.parent_tasks_started, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert_eq!(
        grpc.parent_tasks_finished, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert!(grpc.sessions.sessions_completed() >= healthy, "{grpc:?}");
    if healthy == requests {
        assert_eq!(grpc.sessions.relay_failures(), 0, "{grpc:?}");
    }
    let snapshot = control.native_vless_server_snapshot().unwrap();
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.session_tasks,
            snapshot.raw_io,
            snapshot.worker_threads,
            snapshot.tasks_aborted
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(
        snapshot.tasks_started, snapshot.tasks_joined,
        "{snapshot:?}"
    );
    eprintln!("GRPC_SERVER_TERMINAL grpc={grpc:?} snapshot={snapshot:?}");
    release_probe.assert_released("server");
    snapshot
}
