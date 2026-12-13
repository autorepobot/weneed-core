// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared Go process launcher and XHTTP checks for default and explicit Tokio selection.
//! Selected owners/policies derive from `core_host_process_interop.rs` at HEAD 7201437.
//! No old tests are included. Public methods are intentionally limited to this target.
use super::runtime_api;
use aws_lc_rs::digest::{SHA256, digest};
#[cfg(feature = "transport-xhttp")]
use runtime_api::CoreRunReport;
use runtime_api::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    RealityClientDeadlinePolicy, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_SHORT_ID: &str = "1020304050607080";
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const SERVER_NAME: &str = "www.microsoft.com";
const REALITY_PUBLIC_KEY: &str = "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY";
const POLL: Duration = Duration::from_millis(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PROCESS_START_TIMEOUT: Duration = Duration::from_secs(20);
const PROCESS_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const OBSERVATION_IO_POLL: Duration = Duration::from_millis(100);
const MAX_OBSERVATION_CONNECTIONS: usize = 32;

#[derive(Clone, Copy)]
pub(crate) enum Peer {
    Xray,
}
impl Peer {
    pub(crate) fn identity(self) -> (&'static str, &'static str) {
        match self {
            Self::Xray => ("xray", "XRAY_BIN"),
        }
    }
}
pub(crate) struct NeverResolver;
impl Resolver for NeverResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "fixed H2 fixture requires literal addresses",
        ))
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ObservationTargetReport {
    accepted: usize,
    tls_flights: usize,
    empty_connections: usize,
    cancelled_connections: usize,
    failed_connections: usize,
}
pub(crate) struct ObservationTarget {
    pub(crate) address: SocketAddr,
    stop: Arc<AtomicBool>,
    owner: Option<JoinHandle<Result<ObservationTargetReport, String>>>,
}
impl ObservationTarget {
    pub(crate) fn spawn() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let owner = thread::spawn(move || run_observation_target(listener, &worker_stop));
        Ok(Self {
            address,
            stop,
            owner: Some(owner),
        })
    }
    pub(crate) fn shutdown(mut self) -> Result<ObservationTargetReport, String> {
        self.stop_and_join()
    }
    fn stop_and_join(&mut self) -> Result<ObservationTargetReport, String> {
        self.stop.store(true, Ordering::Release);
        self.owner
            .take()
            .ok_or_else(|| "observation already joined".to_owned())?
            .join()
            .map_err(|_| "observation worker panicked".to_owned())?
    }
}
impl Drop for ObservationTarget {
    fn drop(&mut self) {
        if self.owner.is_some() {
            let _ = self.stop_and_join();
        }
    }
}
fn event(path: &Path, started: Instant, name: &str) -> Result<(), String> {
    let line = format!("{}\t{name}\n", started.elapsed().as_micros());
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(display_error)?
        .write_all(line.as_bytes())
        .map_err(display_error)
}
pub(crate) fn server_json(mode: &str, address: SocketAddr, observation: SocketAddr) -> String {
    format!(
        r#"{{"log":{{"loglevel":"warning"}},"inbounds":[{{"tag":"public-h2","listen":"{}","port":{},"protocol":"vless","settings":{{"clients":[{{"id":"{VLESS_UUID}","flow":""}}],"decryption":"none"}},"streamSettings":{{"network":"xhttp","security":"reality","realitySettings":{{"target":"{observation}","serverNames":["{SERVER_NAME}"],"privateKey":"{REALITY_PRIVATE_KEY}","shortIds":["{REALITY_SHORT_ID}"]}},"xhttpSettings":{{"host":"{SERVER_NAME}","path":"/xhttp/","mode":"{mode}","xPaddingBytes":100,"scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20}}}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct","settings":{{"finalRules":[{{"action":"allow"}}]}}}}],"routing":{{"domainStrategy":"AsIs","rules":[{{"type":"field","network":"tcp","outboundTag":"direct"}}]}}}}"#,
        address.ip(),
        address.port()
    )
}
pub(crate) fn client_json(mode: &str, socks: SocketAddr, server: SocketAddr) -> String {
    let packet_up = if mode == "packet-up" {
        r#","packetUp":{"maxEachPostBytes":4096}"#
    } else {
        ""
    };
    format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"{}","port":{}}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"proxy","protocol":"vless","server":{{"address":"{}","port":{}}},"settings":{{"uuid":"{VLESS_UUID}"}},"transport":{{"type":"xhttp","settings":{{"host":"{SERVER_NAME}","path":"/xhttp/","mode":"{mode}","httpVersion":"h2","padding":{{"bytes":100}}{packet_up}}}}},"security":{{"type":"reality","settings":{{"fingerprint":"chrome","serverName":"{SERVER_NAME}","publicKey":"{REALITY_PUBLIC_KEY}","shortId":"{REALITY_SHORT_ID}"}}}}}}],"route":{{"final":"proxy"}}}}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port()
    )
}
fn exchange(
    socks: SocketAddr,
    target: SocketAddr,
    events: &Path,
    started: Instant,
) -> Result<(), String> {
    exchange_mode(socks, target, events, started, false)
}

fn exchange_mode(
    socks: SocketAddr,
    target: SocketAddr,
    events: &Path,
    started: Instant,
    packet: bool,
) -> Result<(), String> {
    exchange_mode_inner(socks, target, events, started, packet, None)
}

fn exchange_mode_inner(
    socks: SocketAddr,
    target: SocketAddr,
    events: &Path,
    started: Instant,
    packet: bool,
    observed_peer: Option<&mut Option<SocketAddr>>,
) -> Result<(), String> {
    let IpAddr::V4(ip) = target.ip() else {
        return Err("target must be IPv4".to_owned());
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(b"process-uplink");
    let mut socket = TcpStream::connect(socks).map_err(display_error)?;
    if let Some(peer) = observed_peer {
        *peer = Some(socket.local_addr().map_err(display_error)?);
    }
    set_socket_timeouts(&socket)?;
    socket.write_all(&request).map_err(display_error)?;
    event(events, started, "generator_socks_and_pipeline_written")?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("SOCKS method mismatch: {method:?}"));
    }
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).map_err(display_error)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!("SOCKS status mismatch: {:?}", &reply[..4]));
    }
    event(events, started, "generator_socks_success_observed")?;
    if !packet {
        socket.shutdown(Shutdown::Write).map_err(display_error)?;
        event(events, started, "generator_write_shutdown")?;
    }
    let mut response = Vec::new();
    // Exact bound rejects trailing data instead of accumulating arbitrary data.
    Read::by_ref(&mut socket)
        .take(29)
        .read_to_end(&mut response)
        .map_err(display_error)?;
    if response != b"xhttp-readyprocess-downlink" {
        return Err(format!("downlink mismatch: got {} bytes", response.len()));
    }
    event(events, started, "generator_exact_downlink_and_eof_observed")?;
    if packet {
        // Packet-up closes the full logical session on EOF. Keep the local
        // upload direction open until the complete known response and EOF;
        // returning then drops this socket without pretending an independent FIN.
        event(
            events,
            started,
            "generator_packet_response_eof_before_socket_drop",
        )?;
    }
    Ok(())
}
pub(crate) fn registered_peer(peer: Peer) -> Result<(PathBuf, String), String> {
    let (_label, env_name) = peer.identity();
    let binary = PathBuf::from(
        std::env::var_os(env_name)
            .ok_or_else(|| format!("{env_name} is required; point it to the Xray peer executable"))?,
    );
    let actual_hash =
        hex_encode(digest(&SHA256, &fs::read(&binary).map_err(display_error)?).as_ref());
    Ok((binary, actual_hash))
}

fn start_default_core(
    mode: &str,
    server_address: SocketAddr,
) -> Result<(CoreInstance, SocketAddr), String> {
    let socks_reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks_address = socks_reservation.local_addr().map_err(display_error)?;
    let plan = parse_native_config_json(&client_json(mode, socks_address, server_address))
        .map_err(display_error)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    // The default selector dispatches native XHTTP to the shared outbound runtime.
    let prepared =
        CoreInstanceBuilder::new(plan, NeverResolver, FirstAddress, platform, core_policy())
            .with_vless_client(client_security())
            .prepare()
            .map_err(display_error)?;
    drop(socks_reservation);
    Ok((prepared.start().map_err(display_error)?, socks_address))
}

#[cfg(feature = "transport-xhttp")]
fn start_native_core(
    mode: &str,
    server_address: SocketAddr,
) -> Result<(CoreInstance, SocketAddr), String> {
    let socks_reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks_address = socks_reservation.local_addr().map_err(display_error)?;
    let plan = parse_native_config_json(&client_json(mode, socks_address, server_address))
        .map_err(display_error)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared =
        CoreInstanceBuilder::new(plan, NeverResolver, FirstAddress, platform, core_policy())
            .with_vless_client(client_security())
            .with_socks_execution_mode(runtime_api::CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .map_err(display_error)?;
    drop(socks_reservation);
    Ok((prepared.start().map_err(display_error)?, socks_address))
}

#[cfg(feature = "transport-xhttp")]
fn validate_native_core_report(
    report: &CoreRunReport,
    control: &runtime_api::CoreControl,
    mode: &str,
    directory: &Path,
    expected_peer: Option<SocketAddr>,
) -> Result<String, String> {
    let native = report.native_raw_socks().ok_or("native outbound report missing")?;
    let snapshot = control.native_raw_socks_snapshot().ok_or("native owner snapshot missing")?;
    let tasks = native.xhttp_tcp_tasks.ok_or("H2 driver task accounting missing")?;
    let records = control.drain_native_raw_socks_sessions();
    let memory = control.native_raw_socks_memory_snapshot().ok_or("session storage missing")?;
    fs::write(
        directory.join("native-core-observations.txt"),
        format!("core={report:?}\nsnapshot={snapshot:?}\nrecords={records:?}\nmemory={memory:?}\n"),
    ).map_err(display_error)?;

    let [record] = records.as_slice() else {
        return Err(format!("expected one complete H2 session, got {}", records.len()));
    };
    if report.socks_execution_mode() != runtime_api::CoreSocksExecutionMode::NativeVlessRawExperimental
        || !report.is_clean() || !native.clean || !native.resource_cleanup_clean
        || report.dispatcher().established() != 1
        || snapshot != native.snapshot || snapshot.accepted != 1 || snapshot.reports_completed != 1
        || snapshot.tasks_started != 1 || snapshot.tasks_finished != 1 || snapshot.tasks_joined != 1
        || snapshot.records_dropped != 0 || snapshot.blocked != 0 || snapshot.address_rejected != 0
        || snapshot.cancelled != 0 || snapshot.session_errors != 0 || snapshot.close_errors != 0
        || snapshot.tasks_aborted != 0 || snapshot.task_panics != 0 || snapshot.owner_panics != 0
        || snapshot.worker_threads != 0 || snapshot.active != 0 || snapshot.handshakes != 0
        || snapshot.raw_io != 0 || snapshot.registry_entries != 0 || snapshot.frontend_tasks != 0
        || snapshot.reserved_active != 0 || snapshot.reserved_handshakes != 0
        || tasks.started == 0 || tasks.started != tasks.joined || tasks.failed
        || native.shutdown_bound_exceeded || memory.queue_len != 0
        || report.platform().failures() != 0 || report.platform().connects_completed() == 0
    {
        return Err(format!("H2 owner/connection retirement failed; see {}", directory.display()));
    }
    let session = &record.report;
    let counts = &session.counters;
    if record.id != 1 || expected_peer.is_some_and(|peer| record.peer_addr != peer)
        || snapshot.directions_closed != 1
        || session.result != Ok(runtime_api::AsyncRawSocksSessionTermination::DirectionsClosed)
        || session.close_error.is_some() || session.io.first_failure.is_some()
        || session.connect_reply != Some(weneed_socks_wire::SocksReplyCode::Succeeded)
        || counts.uplink.read_bytes != 14 || counts.uplink.committed_bytes != 14
        || counts.downlink.read_bytes != 27 || counts.downlink.committed_bytes != 27
        || counts.pipeline_bytes > 14 || counts.pipeline_committed != counts.pipeline_bytes
        || counts.uplink.first_write_failure.is_some() || counts.downlink.first_write_failure.is_some()
        || session.timings.connect_reply.is_none() || session.timings.close_finished.is_none()
        || session.timings.downlink_eof.is_none()
        || (mode != "packet-up" && (session.upload_eof.is_none() || session.upload_end.is_none()))
        || session.timings.first_upload.is_none() || session.timings.first_download.is_none()
    {
        return Err(format!("H2 session data or EOF failed: {record:?}"));
    }
    Ok(serde_json::json!({
        "mode": mode, "session": record.id, "peer": record.peer_addr,
        "tasks_started": tasks.started, "tasks_joined": tasks.joined, "task_failed": tasks.failed,
        "tcp_connections_completed": report.platform().connects_completed(),
        "uplink_bytes": counts.uplink.committed_bytes, "downlink_bytes": counts.downlink.committed_bytes,
        "pipeline_committed": counts.pipeline_committed, "directions_closed": snapshot.directions_closed,
    }).to_string())
}

#[cfg(feature = "transport-xhttp")]
fn wait_native_completion(control: &runtime_api::CoreControl, deadline: Instant) -> Result<(), String> {
    loop {
        let snapshot = control.native_raw_socks_snapshot();
        if snapshot.is_some_and(|s| s.reports_completed == 1 && s.tasks_finished == 1
            && s.tasks_joined == 1 && s.active == 0 && s.sockets == 0 && s.frontend_tasks == 0)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("native session did not finish: {snapshot:?}"));
        }
        thread::sleep(POLL);
    }
}

pub(crate) fn validate_observation(observed: ObservationTargetReport) -> Result<(), String> {
    if observed.tls_flights == 0
        || observed.failed_connections != 0
        || observed.accepted
            != observed.tls_flights + observed.empty_connections + observed.cancelled_connections
    {
        return Err(format!("Reality observation incomplete: {observed:?}"));
    }
    Ok(())
}

#[cfg(feature = "transport-xhttp")]
pub(super) fn run(peer: Peer, mode: &str) -> Result<(), String> {
    if !matches!(mode, "stream-one" | "stream-up") {
        return Err("fixture only covers streaming gaps".to_owned());
    }
    run_selected(peer, mode, Execution::Default)
}

#[cfg(feature = "transport-xhttp")]
#[derive(Clone, Copy)]
enum Execution {
    Default,
    Native,
}

#[cfg(feature = "transport-xhttp")]
impl Execution {
    fn label(self) -> &'static str {
        match self {
            Self::Default => "default-tokio",
            Self::Native => "native-raw",
        }
    }
    // Existing evidence scripts use "sync" for the default builder's
    // directory, environment variable and JSON field. Both runs use Tokio.
    fn prefix(self) -> &'static str {
        match self {
            Self::Default => "sync",
            Self::Native => "native",
        }
    }
    fn output_root(self) -> &'static str {
        match self {
            Self::Default => "WENEED_H2_GO_SYNC_DIR",
            Self::Native => "WENEED_H2_GO_NATIVE_DIR",
        }
    }
}

#[cfg(feature = "transport-xhttp")]
pub(super) fn run_native(peer: Peer, mode: &str) -> Result<(), String> {
    if !matches!(mode, "packet-up" | "stream-one" | "stream-up") {
        return Err("Native basic fixture requires one of the three H2 modes".to_owned());
    }
    run_selected(peer, mode, Execution::Native)
}

#[cfg(feature = "transport-xhttp")]
fn selected_case_directory(
    mode: &str,
    label: &str,
    prefix: &str,
    execution: Execution,
) -> Result<(String, PathBuf), String> {
    let root = PathBuf::from(
        std::env::var_os(execution.output_root())
            .ok_or_else(|| format!("{} is required", execution.output_root()))?,
    );
    fs::create_dir_all(&root).map_err(display_error)?;
    let case = format!(
        "{prefix}-{mode}-{label}-{}-{}",
        std::process::id(),
        unix_millis()
    );
    let dir = root.join(&case);
    fs::create_dir(&dir).map_err(display_error)?;
    Ok((case, dir))
}

fn write_selected_peer_identity(
    directory: &Path,
    binary: &Path,
    actual_hash: &str,
    label: &str,
    mode: &str,
    execution_name: &str,
) -> Result<(), String> {
    fs::write(
        directory.join("peer-identity.txt"),
        format!(
            "peer={label}\nsha256={actual_hash}\npath={}\nmode={mode}\nexecution={execution_name}\n",
            binary.display()
        ),
    )
    .map_err(display_error)?;
    Ok(())
}

fn write_server_config(
    config_path: &Path,
    mode: &str,
    server_address: SocketAddr,
    observation_address: SocketAddr,
) -> Result<(), String> {
    fs::write(
        config_path,
        server_json(mode, server_address, observation_address),
    )
    .map_err(display_error)?;
    Ok(())
}

#[cfg(feature = "transport-xhttp")]
fn selected_core_fields(
    execution: Execution,
    core_report: &CoreRunReport,
    native_control: Option<&runtime_api::CoreControl>,
    mode: &str,
    dir: &Path,
) -> Result<String, String> {
    match execution {
        Execution::Default => {
            validate_core_report(core_report)?;
            Ok(String::new())
        }
        Execution::Native => {
            let control = native_control
                .ok_or_else(|| "Native Core control was not retained".to_owned())?;
            let facts = validate_native_core_report(core_report, control, mode, dir, None)?;
            Ok(format!(",\"native_observations\":{facts}"))
        }
    }
}

fn assert_case_listeners_rebound(
    server_address: SocketAddr,
    socks_address: SocketAddr,
    target_address: SocketAddr,
    observation_address: SocketAddr,
) -> Result<(), String> {
    for (address, role) in [
        (server_address, "Go"),
        (socks_address, "SOCKS"),
        (target_address, "target"),
        (observation_address, "observation"),
    ] {
        assert_rebind(address, role)?;
    }
    Ok(())
}

fn spawn_process_target(directory: &Path, started: Instant) -> Result<TargetFixture, String> {
    TargetFixture::spawn(
        b"process-uplink",
        b"xhttp-ready",
        b"process-downlink",
        directory.join("target-events.tsv"),
        started,
    )
}

#[cfg(feature = "transport-xhttp")]
fn run_selected(peer: Peer, mode: &str, execution: Execution) -> Result<(), String> {
    let execution_name = execution.label();
    let prefix = execution.prefix();
    let (binary, actual_hash) = registered_peer(peer)?;
    let (label, _) = peer.identity();
    let (case, dir) = selected_case_directory(mode, label, prefix, execution)?;
    let started = Instant::now();
    let events = dir.join("core-generator-events.tsv");
    write_selected_peer_identity(&dir, &binary, &actual_hash, label, mode, execution_name)?;
    let observation = ObservationTarget::spawn()?;
    let observation_address = observation.address;
    let target = spawn_process_target(&dir, started)?;
    let target_address = target.address();
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let server_address = reservation.local_addr().map_err(display_error)?;
    let config_path = dir.join("server.json");
    write_server_config(&config_path, mode, server_address, observation_address)?;
    let mut preflight = ManagedXray::spawn(
        &binary,
        &config_path,
        dir.join("preflight.log"),
        dir.join("preflight-process.txt"),
        true,
    )?;
    if !preflight.wait_for_exit(PROCESS_EXIT_TIMEOUT)?.success() {
        return Err(format!(
            "Go config preflight failed; evidence at {}",
            dir.display()
        ));
    }
    drop(reservation);
    let mut server = ManagedXray::spawn(
        &binary,
        &config_path,
        dir.join("server.log"),
        dir.join("server-process.txt"),
        false,
    )?;
    wait_for_server_ready(server_address, &mut server)?;
    let (core, socks_address) = match execution {
        Execution::Default => start_default_core(mode, server_address)?,
        Execution::Native => start_native_core(mode, server_address)?,
    };
    let native_control = matches!(execution, Execution::Native).then(|| core.control());
    event(&events, started, &format!("{prefix}_core_started"))?;
    let exchange_result = match execution {
        Execution::Default => exchange(socks_address, target_address, &events, started),
        Execution::Native => exchange_mode(
            socks_address,
            target_address,
            &events,
            started,
            mode == "packet-up",
        ),
    };
    let completion = match (&exchange_result, native_control.as_ref()) {
        (Ok(()), Some(control)) => wait_native_completion(control, Instant::now() + IO_TIMEOUT),
        _ => Ok(()),
    };
    let core_report = core.shutdown().map_err(display_error);
    event(&events, started, "core_shutdown_returned")?;
    // Long-lived Go server uses the same bounded controlled stop as the old fixture.
    // Its exit status is recorded honestly; this is not a native Core normal-exit claim.
    let server_result = server.terminate();
    event(&events, started, "owned_go_server_stop_and_reap_returned")?;
    let target_result = target.join();
    let observation_result = observation.shutdown();
    // Persist cleanup facts even when the application exchange failed.
    fs::write(dir.join("outcome.txt"), format!("exchange={exchange_result:?}\ncore={core_report:?}\nserver={server_result:?}\ntarget={target_result:?}\nobservation={observation_result:?}\n")).map_err(display_error)?;
    exchange_result?;
    completion?;
    let core_report = core_report?;
    let native_fields = selected_core_fields(
        execution, &core_report,
        native_control.as_ref(),
        mode,
        &dir,
    )?;
    server_result?;
    target_result?.map_err(display_error)?;
    validate_observation(observation_result?)?;
    assert_case_listeners_rebound(server_address, socks_address, target_address, observation_address)?;
    fs::write(dir.join("result.json"), format!(r#"{{"schema":1,"status":"pass","execution":"{execution_name}","mode":"{mode}","peer":"{label}","peer_sha256":"{actual_hash}","uplink_bytes":14,"downlink_bytes":27,"target_eof_observed":true,"target_late_reply_after_eof_claimed":false,"core_clean":true,"go_process_reaped":true,"target_joined":true,"observation_joined":true,"all_listeners_rebound":true{native_fields}}}"#)).map_err(display_error)?;
    println!(
        "H2_{}_GO|case={case}|mode={mode}|peer={label}|status=pass|evidence={}",
        prefix.to_ascii_uppercase(),
        dir.display()
    );
    Ok(())
}

fn observer_wait(child: &mut Child, deadline: Instant) -> Result<ExitStatus, String> {
    loop {
        if let Some(status) = child.try_wait().map_err(display_error)? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err("process creation observer deadline exceeded".to_owned());
        }
        thread::sleep(POLL);
    }
}

struct HeldChildIdentity {
    creation_filetime: u64,
    exit_filetime: u64,
    image_path: PathBuf,
    image_identity_basis: String,
}

fn parse_held_identity(
    text: &str,
    child_id: u32,
    expected_hash: &str,
) -> Result<HeldChildIdentity, String> {
    let prefix = format!("target_pid={child_id}|");
    let identity = text
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .ok_or_else(|| "process creation observer omitted the held target identity".to_owned())?;
    let field = |name: &str| {
        identity
            .split('|')
            .filter_map(|part| part.split_once('='))
            .find_map(|(key, value)| (key == name).then_some(value))
            .ok_or_else(|| format!("process creation observer omitted {name}"))
    };
    let creation_filetime = field("creation_filetime")?
        .parse::<u64>()
        .map_err(display_error)?;
    let exit_filetime = field("exit_filetime")?
        .parse::<u64>()
        .map_err(display_error)?;
    let basis = field("image_identity_basis")?;
    let image_path = field("image_path")?;
    if creation_filetime == 0
        || image_path.is_empty()
        || !field("image_sha256")?.eq_ignore_ascii_case(expected_hash)
        || !matches!(
            basis,
            "spawn-bound-exited-held-handle"
                | "spawn-bound-query-race-exited-held-handle"
                | "live-image-query-and-file-hash"
        )
        || (basis.starts_with("spawn-bound") && exit_filetime == 0)
    {
        return Err("process creation observer returned an invalid held identity".to_owned());
    }
    Ok(HeldChildIdentity {
        creation_filetime,
        exit_filetime,
        image_path: PathBuf::from(image_path),
        image_identity_basis: basis.to_owned(),
    })
}

fn held_child_creation(
    child: &Child,
    record_path: &Path,
    expected_image: &Path,
    expected_hash: &str,
) -> Result<HeldChildIdentity, String> {
    // The original Child and its Windows handle stay alive during duplication,
    // including when a fast config preflight has already exited.
    let script_path = record_path.with_extension("observer.ps1");
    let output_path = record_path.with_extension("observer.txt");
    let error_path = record_path.with_extension("observer.stderr.txt");
    fs::write(&script_path, include_str!("process_creation.ps1")).map_err(display_error)?;
    let output = create_log(&output_path)?;
    let errors = create_log(&error_path)?;
    let mut command = Command::new("pwsh");
    command
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
        .arg(&script_path)
        .arg("-SourceProcessId")
        .arg(std::process::id().to_string())
        .arg("-SourceHandle")
        .arg((child.as_raw_handle() as usize).to_string())
        .arg("-ExpectedChildId")
        .arg(child.id().to_string())
        .arg("-ExpectedImage")
        .arg(expected_image)
        .arg("-ExpectedSha256")
        .arg(expected_hash)
        .stdin(Stdio::null())
        .stdout(Stdio::from(output))
        .stderr(Stdio::from(errors));
    configure_child_process(&mut command);
    let mut observer = command.spawn().map_err(display_error)?;
    let observer_id = observer.id();
    let result = observer_wait(&mut observer, Instant::now() + PROCESS_EXIT_TIMEOUT);
    let status = match result {
        Ok(status) => status,
        Err(error) => {
            let kill_result = observer.kill();
            let cleanup = observer_wait(&mut observer, Instant::now() + PROCESS_EXIT_TIMEOUT);
            let line = format!(
                "observer_parent_event=controlled-kill-requested|pid={observer_id}|kill={kill_result:?}|reap={cleanup:?}\n"
            );
            let _ = OpenOptions::new()
                .append(true)
                .open(&output_path)
                .and_then(|mut file| file.write_all(line.as_bytes()));
            return Err(error);
        }
    };
    let text = fs::read_to_string(&output_path).map_err(display_error)?;
    let observer_prefix = format!("observer_pid={observer_id}|creation_filetime=");
    let line =
        format!("observer_parent_event=natural-exit-reaped|pid={observer_id}|status={status}\n");
    OpenOptions::new()
        .append(true)
        .open(&output_path)
        .map_err(display_error)?
        .write_all(line.as_bytes())
        .map_err(display_error)?;
    let observer_creation = text
        .lines()
        .find_map(|line| line.strip_prefix(&observer_prefix))
        .and_then(|fields| fields.split('|').next())
        .and_then(|value| value.parse::<u64>().ok());
    if !status.success() || observer_creation.is_none_or(|value| value == 0) {
        return Err(format!(
            "process creation observer failed; evidence at {}",
            output_path.display()
        ));
    }
    parse_held_identity(&text, child.id(), expected_hash)
}

pub(crate) struct ManagedXray {
    child: Child,
    log_path: PathBuf,
    record_path: PathBuf,
    argv: String,
    started_ms: u128,
    creation_filetime: Option<u64>,
    identity_query_exit_filetime: Option<u64>,
    image_identity_basis: String,
    image_path: PathBuf,
    image_sha256: String,
    controlled_kill_requested: bool,
    reaped: bool,
}

impl ManagedXray {
    pub(crate) fn spawn(
        binary: &Path,
        config: &Path,
        log_path: PathBuf,
        record_path: PathBuf,
        config_test: bool,
    ) -> Result<Self, String> {
        let log = create_log(&log_path)?;
        let stderr = log.try_clone().map_err(display_error)?;
        let mut command = Command::new(binary);
        command
            .arg("run")
            .arg("-format")
            .arg("json")
            .arg("-c")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        if config_test {
            command.arg("-test");
        }
        configure_child_process(&mut command);
        let argv = format!(
            "{} run -format json -c {}{}",
            binary.display(),
            config.display(),
            if config_test { " -test" } else { "" }
        );
        let image_sha256 =
            hex_encode(digest(&SHA256, &fs::read(binary).map_err(display_error)?).as_ref());
        let image_path = PathBuf::from(
            binary
                .canonicalize()
                .map_err(display_error)?
                .to_string_lossy()
                .replace("\\\\?\\", ""),
        );
        let started_ms = unix_millis();
        let child = command
            .spawn()
            .map_err(|error| format!("spawning {}: {error}", binary.display()))?;
        let mut managed = Self {
            child,
            log_path,
            record_path,
            argv,
            started_ms,
            creation_filetime: None,
            identity_query_exit_filetime: None,
            image_identity_basis: "unknown".to_owned(),
            image_path,
            image_sha256,
            controlled_kill_requested: false,
            reaped: false,
        };
        match held_child_creation(
            &managed.child,
            &managed.record_path,
            &managed.image_path,
            &managed.image_sha256,
        ) {
            Ok(identity) => {
                managed.creation_filetime = Some(identity.creation_filetime);
                managed.identity_query_exit_filetime = Some(identity.exit_filetime);
                managed.image_identity_basis = identity.image_identity_basis;
                if !identity
                    .image_path
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&managed.image_path.to_string_lossy())
                {
                    managed.record("creation-query-image-mismatch", None)?;
                    return Err(
                        "held child image path differs from the fixed executable".to_owned()
                    );
                }
                managed.image_path = identity.image_path;
            }
            Err(error) => {
                managed.record("creation-query-failed", None)?;
                return Err(error);
            }
        }
        managed.record("started", None)?;
        Ok(managed)
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(super) fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let status = self.child.try_wait().map_err(display_error)?;
        if let Some(status) = status {
            self.reaped = true;
            self.record(
                if self.controlled_kill_requested {
                    "controlled-kill-reaped"
                } else {
                    "natural-exit-reaped"
                },
                Some(status),
            )?;
        }
        Ok(status)
    }

    pub(crate) fn wait_for_exit(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_status()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "process {} did not exit within {timeout:?}",
                    self.pid()
                ));
            }
            thread::sleep(POLL);
        }
    }

    pub(crate) fn terminate(&mut self) -> Result<ExitStatus, String> {
        if let Some(status) = self.try_status()? {
            return Ok(status);
        }
        self.record("controlled-kill-requested", None)?;
        self.controlled_kill_requested = true;
        self.child.kill().map_err(display_error)?;
        self.wait_for_exit(PROCESS_EXIT_TIMEOUT)
    }

    pub(super) fn log_tail(&self) -> String {
        format!("diagnostics retained at {}", self.log_path.display())
    }

    fn record(&self, event: &str, status: Option<ExitStatus>) -> Result<(), String> {
        let mut record = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.record_path)
            .map_err(display_error)?;
        writeln!(
            record,
            "event={event}|pid={}|started_ms={}|started_ms_kind=spawn-observation|creation_filetime={}|identity_query_exit_filetime={}|image_identity_basis={}|image_path={}|image_sha256={}|observed_ms={}|exit_code={}|argv={}|stdout_stderr={}",
            self.pid(),
            self.started_ms,
            self.creation_filetime.map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            self.identity_query_exit_filetime.map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            self.image_identity_basis,
            self.image_path.display(),
            self.image_sha256,
            unix_millis(),
            status.and_then(|status| status.code()).map_or_else(
                || "running".to_owned(),
                |code| code.to_string()
            ),
            self.argv,
            self.log_path.display()
        )
        .map_err(display_error)
    }
}

fn configure_child_process(command: &mut Command) {
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    #[cfg(target_os = "linux")]
    let _ = command;
}

impl Drop for ManagedXray {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            self.reaped = true;
            let _ = self.record("drop-natural-exit-reaped", Some(status));
            return;
        }
        let _ = self.record("drop-controlled-kill-requested", None);
        self.controlled_kill_requested = true;
        let _ = self.child.kill();
        let deadline = Instant::now() + PROCESS_EXIT_TIMEOUT;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    self.reaped = true;
                    let _ = self.record("drop-reaped", Some(status));
                    return;
                }
                Ok(None) => thread::sleep(POLL),
                Err(_) => return,
            }
        }
    }
}

struct TargetFixture {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl TargetFixture {
    pub(super) fn spawn(
        expected_uplink: &'static [u8],
        initial_downlink: &'static [u8],
        downlink: &'static [u8],
        events: PathBuf,
        started: Instant,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        Self::spawn_bound(
            listener,
            expected_uplink,
            initial_downlink,
            downlink,
            events,
            started,
        )
    }

    fn spawn_bound(
        listener: TcpListener,
        expected_uplink: &'static [u8],
        initial_downlink: &'static [u8],
        downlink: &'static [u8],
        events: PathBuf,
        started: Instant,
    ) -> Result<Self, String> {
        let address = listener.local_addr().map_err(display_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            run_target_exchange(
                &listener,
                expected_uplink,
                initial_downlink,
                downlink,
                &worker_stop,
                &events,
                started,
            )
        });
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn join(mut self) -> Result<io::Result<()>, String> {
        let Some(worker) = self.worker.take() else {
            return Err("application target worker was already joined".to_owned());
        };
        worker
            .join()
            .map_err(|_| "application target worker panicked".to_owned())
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, OBSERVATION_IO_POLL);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for TargetFixture {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.stop_and_join();
        }
    }
}

fn run_target_exchange(
    listener: &TcpListener,
    expected_uplink: &[u8],
    initial_downlink: &[u8],
    downlink: &[u8],
    stop: &AtomicBool,
    events: &Path,
    started: Instant,
) -> io::Result<()> {
    let mut socket = accept_with_deadline(listener, PROCESS_START_TIMEOUT, stop)?;
    socket.set_read_timeout(Some(OBSERVATION_IO_POLL))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    if stop.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "application target was cancelled",
        ));
    }
    event(events, started, "target_accepted").map_err(io::Error::other)?;
    let io_deadline = Instant::now() + IO_TIMEOUT;
    socket.write_all(initial_downlink)?;
    socket.write_all(downlink)?;
    socket.flush()?;
    socket.shutdown(Shutdown::Write)?;
    event(
        events,
        started,
        "target_full_downlink_sent_and_write_shutdown",
    )
    .map_err(io::Error::other)?;
    let mut uplink = Vec::with_capacity(expected_uplink.len());
    let mut buffer = [0_u8; 1024];
    loop {
        if Instant::now() >= io_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "target EOF apparatus deadline",
            ));
        }
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "application target was cancelled",
            ));
        }
        match socket.read(&mut buffer) {
            Ok(0) => {
                event(events, started, "target_tcp_eof_observed").map_err(io::Error::other)?;
                break;
            }
            Ok(read) => {
                uplink.extend_from_slice(&buffer[..read]);
                if uplink.len() > expected_uplink.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "target received excess uplink",
                    ));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    if uplink != expected_uplink {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "target received unexpected uplink",
        ));
    }
    event(events, started, "target_exact_uplink_verified").map_err(io::Error::other)?;
    Ok(())
}

fn run_observation_target(
    listener: TcpListener,
    stop: &Arc<AtomicBool>,
) -> Result<ObservationTargetReport, String> {
    listener.set_nonblocking(true).map_err(display_error)?;
    let mut workers = Vec::new();
    let mut report = ObservationTargetReport::default();
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((socket, _)) => {
                report.accepted += 1;
                if workers.len() >= MAX_OBSERVATION_CONNECTIONS {
                    report.failed_connections += 1;
                    drop(socket);
                    continue;
                }
                let worker_stop = Arc::clone(stop);
                workers.push(thread::spawn(move || {
                    run_observation_connection(socket, &worker_stop)
                }));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) => return Err(display_error(error)),
        }
    }
    drop(listener);
    for worker in workers {
        match worker.join() {
            Ok(ObservationConnectionOutcome::TlsFlight) => report.tls_flights += 1,
            Ok(ObservationConnectionOutcome::Empty) => report.empty_connections += 1,
            Ok(ObservationConnectionOutcome::Cancelled) => report.cancelled_connections += 1,
            Ok(ObservationConnectionOutcome::Failed) | Err(_) => report.failed_connections += 1,
        }
    }
    Ok(report)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObservationConnectionOutcome {
    TlsFlight,
    Empty,
    Cancelled,
    Failed,
}

fn run_observation_connection(
    mut socket: TcpStream,
    stop: &AtomicBool,
) -> ObservationConnectionOutcome {
    if socket.set_nonblocking(false).is_err()
        || socket.set_read_timeout(Some(OBSERVATION_IO_POLL)).is_err()
        || socket.set_write_timeout(Some(OBSERVATION_IO_POLL)).is_err()
    {
        return ObservationConnectionOutcome::Failed;
    }
    let config = ordinary_observation_server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let mut connection = ServerConnection::new(config)
        .unwrap_or_else(|error| panic!("building observation TLS connection: {error}"));
    loop {
        if stop.load(Ordering::Acquire) {
            return ObservationConnectionOutcome::Cancelled;
        }
        match connection.read_tls(&mut socket) {
            Ok(0) => return ObservationConnectionOutcome::Empty,
            Ok(_) => match connection.process_new_packets() {
                Ok(_) if connection.wants_write() => break,
                Ok(_) => {}
                Err(_) => return ObservationConnectionOutcome::Failed,
            },
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                ) =>
            {
                return ObservationConnectionOutcome::Empty;
            }
            Err(_) => return ObservationConnectionOutcome::Failed,
        }
    }
    let mut first_flight = Vec::new();
    while connection.wants_write() {
        match connection.write_tls(&mut first_flight) {
            Ok(0) | Err(_) => return ObservationConnectionOutcome::Failed,
            Ok(_) => {}
        }
    }
    append_observation_record(&mut first_flight, 768);
    append_observation_record(&mut first_flight, 256);
    append_observation_record(&mut first_flight, 128);
    if socket.write_all(&first_flight).is_err() || socket.flush().is_err() {
        return ObservationConnectionOutcome::Failed;
    }
    let mut buffer = [0_u8; 4096];
    loop {
        if stop.load(Ordering::Acquire) {
            return ObservationConnectionOutcome::Cancelled;
        }
        match socket.read(&mut buffer) {
            Ok(0) => return ObservationConnectionOutcome::TlsFlight,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                ) =>
            {
                return ObservationConnectionOutcome::TlsFlight;
            }
            Err(_) => return ObservationConnectionOutcome::Failed,
        }
    }
}

fn append_observation_record(first_flight: &mut Vec<u8>, total_length: usize) {
    let payload_length = total_length - 5;
    first_flight.extend_from_slice(&[
        23,
        3,
        3,
        u8::try_from(payload_length >> 8).unwrap(),
        u8::try_from(payload_length & 0xff).unwrap(),
    ]);
    first_flight.resize(first_flight.len() + payload_length, 0);
}

pub(super) fn accept_with_deadline(
    listener: &TcpListener,
    timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "application target was cancelled before accept",
            ));
        }
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "interop listener accept deadline exceeded",
                    ));
                }
                thread::sleep(POLL);
            }
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn set_socket_timeouts(socket: &TcpStream) -> Result<(), String> {
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)
}

pub(super) fn assert_rebind(address: SocketAddr, owner: &str) -> Result<(), String> {
    TcpListener::bind(address)
        .map(drop)
        .map_err(|error| format!("{owner} {address} was not released: {error}"))
}

pub(crate) fn core_policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), POLL).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(12), POLL).unwrap();
    let listener = SocksListenerPolicy::new(16, 32, POLL, Duration::from_secs(5), session).unwrap();
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(7)).unwrap()
}

pub(crate) fn client_security() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(7),
        POLL,
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}

fn ordinary_observation_server_config(alpn_protocols: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(ORDINARY_LEAF)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
    )
    .unwrap();
    config.alpn_protocols = alpn_protocols;
    Arc::new(config)
}

#[cfg(feature = "transport-xhttp")]
fn validate_core_report(report: &CoreRunReport) -> Result<(), String> {
    let platform = report.platform();
    if !report.is_clean()
        || report.socks_execution_mode()
            != runtime_api::CoreSocksExecutionMode::NativeVlessRawExperimental
        || report.dispatcher().established() != 1
        || platform.sockets_created() != 1
        || platform.policy_calls() != 1
        || platform.sockets_protected() != 1
        || platform.sockets_bound() != 1
        || platform.connects_started() != 1
        || platform.connects_completed() != 1
        || platform.failures() != 0
    {
        return Err(format!("unexpected Core report: {report:?}"));
    }
    let raw = report
        .native_raw_socks()
        .ok_or_else(|| format!("expected native raw SOCKS report: {report:?}"))?;
    if !raw.resource_cleanup_clean
        || raw.snapshot.accepted != 1
        || raw.snapshot.session_errors != 0
        || raw.snapshot.cancelled != 0
        || raw.snapshot.active != 0
        || raw.snapshot.raw_io != 0
        || raw.snapshot.worker_threads != 0
    {
        return Err(format!("unexpected native raw SOCKS report: {raw:?}"));
    }
    Ok(())
}

pub(crate) fn wait_for_server_ready(
    address: SocketAddr,
    process: &mut ManagedXray,
) -> Result<(), String> {
    let deadline = Instant::now() + PROCESS_START_TIMEOUT;
    loop {
        if let Some(status) = process.try_status()? {
            return Err(format!(
                "Xray process exited {status} before readiness: {}",
                process.log_tail()
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "Xray listener {address} was not ready: {}",
                process.log_tail()
            ));
        }
        match TcpStream::connect_timeout(&address, remaining.min(Duration::from_millis(100))) {
            Ok(socket) => {
                drop(socket);
                return Ok(());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::AddrNotAvailable
                ) =>
            {
                thread::sleep(POLL);
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn create_log(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(display_error)
}

fn hex_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(input.len() * 2);
    for byte in input {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

pub(crate) fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[cfg(feature = "transport-xhttp")]
#[path = "fallback.rs"]
pub(crate) mod fallback;
