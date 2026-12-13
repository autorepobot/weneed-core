#![cfg(feature = "experimental-vless-raw-async")]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cross-platform Core shutdown coverage. Shared Rust fixtures own the
//! actual Core pair; each test runs in a bounded self-child so a stuck owner
//! cannot leave fixture threads or sockets behind in the regression process.
use weneed_runtime as runtime_api;

#[allow(
    dead_code,
    reason = "Reuse the established Rust Core and material fixture"
)]
#[path = "reality_vision_server_async/fixture.rs"]
mod fixture;
#[allow(
    dead_code,
    reason = "Reuse the established TLS material and observation socket"
)]
#[path = "reality_vision_server_async/inner.rs"]
mod inner;
#[path = "reality_vision_server_async/vision_cases.rs"]
mod vision_cases;

use fixture::{CoreOwner, IO, err};
use inner::{AppSocket, TlsConfigs, WireTotals};
use runtime_api::{
    AllowAllSocketPolicy, AsyncRawSocksSessionTermination, CoreControl, CoreInstanceBuilder,
    CoreLifecycleState, CoreRunReport, CoreSocksExecutionMode, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, RawServerAsyncSnapshot, RawServerExecution,
    VlessRawBodyMode, VlessRawSecurity, VlessRawUploadEnd, VlessServerCoreReport,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const CHILD_ENV: &str = "WENEED_LINUX_DD_CORE_CHILD";
const CASE_BOUND: Duration = Duration::from_mins(2);
const DELAY: Duration = Duration::from_millis(1200);
const UP: &[u8] = b"linux-dd-core-exact-uplink";
const DOWN: &[u8] = b"linux-dd-core-exact-downlink";
const NEXT: &[u8] = b"both-users-still-active";
const ACK: &[u8] = b"both-users-made-progress";
const UUID2: &str = "00000000-0000-0000-0000-000000000002";
const VISION: &str = "vision";
// Registered test-only Reality fixture identity, shared with the existing Core tests.
const REALITY_PRIVATE: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_PUBLIC: &str = "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY";

struct ChildOwner(Option<Child>);
impl Drop for ChildOwner {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn bounded_case(name: &str, run: impl FnOnce() -> Result<(), String>) {
    if std::env::var(CHILD_ENV).as_deref() == Ok(name) {
        run().unwrap();
        // All owned fixtures have returned and dropped. Keep the child's
        // successful harness summary out of the parent Cargo test totals.
        std::process::exit(0);
    }
    let mut owner = ChildOwner(Some(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, name)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    ));
    let deadline = Instant::now() + CASE_BOUND;
    loop {
        if let Some(status) = owner.0.as_mut().unwrap().try_wait().unwrap() {
            // try_wait reaped this exact self-child; disarm the kill/wait guard.
            let _ = owner.0.take();
            assert!(status.success(), "{name}: self-child failed: {status}");
            return;
        }
        assert!(Instant::now() < deadline, "{name}: hard case deadline");
        thread::sleep(Duration::from_millis(10));
    }
}

struct Peer<T>(Option<JoinHandle<Result<T, String>>>);
impl<T> Peer<T> {
    fn finish(&mut self) -> Result<T, String> {
        self.0
            .take()
            .ok_or("peer already joined")?
            .join()
            .map_err(|_| "controlled peer panicked".to_owned())?
    }
}
impl<T> Drop for Peer<T> {
    fn drop(&mut self) {
        if let Some(worker) = self.0.take() {
            // All peer reads/accepts are IO-bounded; the self-child is the hard bound.
            let _ = worker.join();
        }
    }
}
fn spawn_peer<T: Send + 'static>(
    name: &str,
    run: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<Peer<T>, String> {
    Ok(Peer(Some(
        thread::Builder::new()
            .name(name.to_owned())
            .spawn(run)
            .map_err(err)?,
    )))
}

struct Observation {
    stop: Arc<AtomicBool>,
    peer: Peer<usize>,
}
impl Observation {
    fn start(material: &Path) -> Result<(Self, SocketAddr), String> {
        let (listener, address) = fixture::listener()?;
        listener.set_nonblocking(true).map_err(err)?;
        let configs = TlsConfigs::load(material, true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let peer = spawn_peer("linux-dd-observation", move || {
            let mut flights = 0;
            while !worker_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let mut socket = AppSocket::server(
                            socket,
                            Arc::clone(&configs.server),
                            Arc::new(WireTotals::default()),
                        )?;
                        let outcome = socket.read(&mut [0_u8; 1]);
                        if !socket.observation_flight_abandoned() {
                            return Err(format!("unexpected observation outcome: {outcome:?}"));
                        }
                        flights += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(err(error)),
                }
            }
            Ok(flights)
        })?;
        Ok((Self { stop, peer }, address))
    }
    fn finish(&mut self) -> Result<usize, String> {
        self.stop.store(true, Ordering::SeqCst);
        self.peer.finish()
    }
}
impl Drop for Observation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

struct CaseDirectory {
    path: PathBuf,
    temporary: bool,
}
impl std::ops::Deref for CaseDirectory {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}
impl Drop for CaseDirectory {
    fn drop(&mut self) {
        if self.temporary {
            // The path was allocated below the OS temporary directory by this
            // case and never names the evidence root supplied by the runner.
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn case_directory(name: &str) -> Result<CaseDirectory, String> {
    let evidence = std::env::var_os("WENEED_LINUX_DD_EVIDENCE");
    let temporary = evidence.is_none();
    let base = evidence.map_or_else(std::env::temp_dir, PathBuf::from);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(err)?
        .as_nanos();
    let directory = base.join(format!("{name}-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&directory).map_err(err)?;
    eprintln!("LINUX_DD_CASE_DIR={}", directory.display());
    Ok(CaseDirectory {
        path: directory,
        temporary,
    })
}

fn material(directory: &Path) -> Result<fixture::Material, String> {
    inner::generate_material(directory)?;
    let root_der = fs::read(directory.join("root.der")).map_err(err)?;
    let cert_der = fs::read(directory.join("leaf.der")).map_err(err)?;
    let key_der = fs::read(directory.join("key.der")).map_err(err)?;
    let result = fixture::Material {
        root: directory.join("root.pem"),
        cert: directory.join("leaf.pem"),
        key: directory.join("leaf-key.pem"),
        root_der,
        cert_der,
        key_der,
    };
    fixture::write_pem(&result.root, "CERTIFICATE", &result.root_der)?;
    fixture::write_pem(&result.cert, "CERTIFICATE", &result.cert_der)?;
    fixture::write_pem(&result.key, "PRIVATE KEY", &result.key_der)?;
    Ok(result)
}

fn free_address() -> Result<SocketAddr, String> {
    let (reservation, address) = fixture::listener()?;
    drop(reservation);
    Ok(address)
}

fn reality_server(address: SocketAddr, observation: SocketAddr, users: &Value) -> Value {
    json!({"general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"server","listen":{"address":"127.0.0.1","port":address.port()},
        "protocol":"vless","settings":{"users":users},
        "transport":{"type":"tcp"},
        "security":{"type":"reality","settings":{
            "dest":observation.to_string(),"serverNames":["localhost"],"privateKey":REALITY_PRIVATE,
            "minClientVer":"26.6.27","maxClientVer":"26.6.27","maxTimeDiffSecs":5,
            "shortIds":["1020304050607080"]}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}})
}

fn raw_client(
    address: SocketAddr,
    server: SocketAddr,
    reality: bool,
    vision: bool,
    id: &str,
) -> Value {
    let mut settings = json!({"uuid":id});
    if vision {
        settings["flow"] = json!(VISION);
    }
    let security = if reality {
        json!({"type":"reality","settings":{
            "fingerprint":"chrome","serverName":"localhost","publicKey":REALITY_PUBLIC,
            "shortId":"1020304050607080","clientVer":"26.6.27"}})
    } else {
        json!({"type":"none"})
    };
    json!({"general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"local","listen":{"address":"127.0.0.1","port":address.port()},
        "protocol":"socks","settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"raw","protocol":"vless","server":{"address":"127.0.0.1","port":server.port()},
        "settings":settings,"transport":{"type":"tcp"},"security":security}],
        "route":{"final":"raw"}})
}

fn mode(owner: &CoreOwner, expected: CoreSocksExecutionMode) {
    let status = owner.control.status();
    assert_eq!(status.state(), CoreLifecycleState::Running);
    assert_eq!(status.socks_execution_mode(), expected);
}

fn eof(socket: &mut TcpStream) -> Result<(), String> {
    let count = socket.read(&mut [0_u8; 1]).map_err(err)?;
    if count != 0 {
        return Err("unexpected bytes instead of exact directional EOF".to_owned());
    }
    Ok(())
}
fn exact(socket: &mut TcpStream, expected: &[u8]) -> Result<(), String> {
    let mut actual = vec![0; expected.len()];
    socket.read_exact(&mut actual).map_err(err)?;
    if actual != expected {
        return Err("controlled payload differs".to_owned());
    }
    Ok(())
}

fn directional_exchange(socks: SocketAddr, download_first: bool) -> Result<Value, String> {
    let (listener, target) = fixture::listener()?;
    let mut peer = spawn_peer("linux-dd-directional-target", move || {
        let mut socket = fixture::accept(&listener)?;
        if download_first {
            socket.write_all(DOWN).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
        }
        exact(&mut socket, UP)?;
        eof(&mut socket)?;
        if !download_first {
            thread::sleep(DELAY);
            socket.write_all(DOWN).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
        }
        Ok(())
    })?;
    let application = (|| -> Result<Value, String> {
        let mut socket = fixture::socks(socks, target, false, &[])?;
        let began;
        if download_first {
            exact(&mut socket, DOWN)?;
            eof(&mut socket)?;
            began = Instant::now();
            thread::sleep(DELAY);
            socket.write_all(UP).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
        } else {
            socket.write_all(UP).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
            began = Instant::now();
            exact(&mut socket, DOWN)?;
            eof(&mut socket)?;
        }
        assert!(
            began.elapsed() >= DELAY,
            "reverse lifetime shorter than 1200ms"
        );
        Ok(
            json!({"download_first":download_first,"delay_ms":began.elapsed().as_millis(),
            "up_bytes":UP.len(),"down_bytes":DOWN.len(),"exact_eof":true}),
        )
    })();
    let target = peer.finish();
    let evidence = application?;
    target?;
    Ok(evidence)
}

fn wait_server(
    control: &CoreControl,
    test: impl Fn(&RawServerAsyncSnapshot) -> bool,
) -> Result<RawServerAsyncSnapshot, String> {
    let deadline = Instant::now() + IO;
    loop {
        let snapshot = control
            .native_vless_server_snapshot()
            .ok_or("actual async server snapshot absent")?;
        if test(&snapshot) {
            return Ok(snapshot);
        }
        if Instant::now() >= deadline {
            return Err(format!("server observation deadline: {snapshot:?}"));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn stop_client(
    owner: &mut CoreOwner,
    sessions: usize,
    body: VlessRawBodyMode,
    security: VlessRawSecurity,
) -> Result<Value, String> {
    let deadline = Instant::now() + IO;
    loop {
        let snapshot = owner
            .control
            .native_raw_socks_snapshot()
            .ok_or("native client snapshot absent")?;
        if snapshot.tasks_joined == sessions {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("client join deadline: {snapshot:?}"));
        }
        thread::sleep(Duration::from_millis(5));
    }
    let report = owner.shutdown()?;
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.terminal_state(), CoreLifecycleState::Stopped);
    let snapshot = owner.control.native_raw_socks_snapshot().unwrap();
    assert_eq!(
        (
            snapshot.tasks_started,
            snapshot.tasks_finished,
            snapshot.tasks_joined
        ),
        (sessions, sessions, sessions)
    );
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.frontend_tasks,
            snapshot.raw_io,
            snapshot.worker_threads
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(
        (
            snapshot.reserved_active,
            snapshot.reserved_handshakes,
            snapshot.registry_entries
        ),
        (0, 0, 0)
    );
    assert!(!snapshot.listener_alive && !snapshot.owner_alive);
    let records = owner.control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), sessions);
    for record in &records {
        assert_eq!(
            record.report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        assert_eq!(record.report.io.body_mode, Some(body));
        assert_eq!(record.report.io.security, Some(security));
        // This client field records ordinary TLS only. Reality close_notify
        // conservation is exposed by the authenticated server snapshot below.
        if security == VlessRawSecurity::Tls {
            assert!(
                record.report.io.tls_peer_close_notify_at.is_some(),
                "{record:?}"
            );
        }
        assert!(
            match security {
                VlessRawSecurity::Plain => matches!(
                    record.report.upload_end,
                    Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
                ),
                VlessRawSecurity::Tls | VlessRawSecurity::Reality => matches!(
                    record.report.upload_end,
                    Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
                ),
            },
            "{record:?}"
        );
        assert!(record.report.io.first_failure.is_none(), "{record:?}");
    }
    Ok(
        json!({"report":format!("{report:?}"),"records":format!("{records:?}"),"listener_rebound":true}),
    )
}

fn stop_async_server(owner: &mut CoreOwner, sessions: usize) -> Result<Value, String> {
    wait_server(&owner.control, |snapshot| {
        snapshot.sessions_completed == sessions && snapshot.active == 0
    })?;
    let report = owner.shutdown()?;
    assert!(report.is_clean(), "{report:?}");
    let snapshot = owner.control.native_vless_server_snapshot().unwrap();
    assert_eq!(
        (
            snapshot.tasks_started,
            snapshot.tasks_finished,
            snapshot.tasks_joined
        ),
        (sessions, sessions, sessions)
    );
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.session_tasks,
            snapshot.raw_io,
            snapshot.worker_threads
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(
        (snapshot.reserved_active, snapshot.reserved_handshakes),
        (0, 0)
    );
    assert_eq!(
        (
            snapshot.bridge_inflight,
            snapshot.bridge_queued,
            snapshot.bridge_active,
            snapshot.bridge_worker_alive
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        (
            snapshot.sessions_cancelled,
            snapshot.relay_failures,
            snapshot.task_panics,
            snapshot.worker_panics
        ),
        (0, 0, 0, 0)
    );
    assert!(!snapshot.listener_alive);
    if let Some(reality) = &snapshot.reality {
        assert_eq!(reality.authenticated_completed, sessions);
        assert_eq!(
            (
                reality.authenticated_failed,
                reality.authenticated_cancelled,
                reality.fallback_started
            ),
            (0, 0, 0)
        );
        let cpu = reality.cpu.as_ref().unwrap();
        assert_eq!(
            (cpu.queued, cpu.active, cpu.inflight, cpu.worker_alive),
            (0, 0, 0, 0)
        );
        assert_eq!(cpu.submitted, cpu.finished);
    }
    match report.native_vless_server().unwrap() {
        VlessServerCoreReport::Tls(tls) => {
            assert_eq!(tls.service().execution(), RawServerExecution::AsyncShared);
            assert_eq!(tls.tls13_handshakes(), sessions);
            assert_eq!(tls.vless_responses_flushed(), sessions);
            assert_eq!(
                (tls.close_notify_received(), tls.close_notify_sent()),
                (sessions, sessions)
            );
        }
        VlessServerCoreReport::Reality(reality) => {
            assert_eq!(reality.authenticated_completed(), sessions);
            assert_eq!(
                (snapshot.close_notify_received, snapshot.close_notify_sent),
                (sessions, sessions)
            );
        }
        VlessServerCoreReport::Plain(_) => {
            return Err("unexpected plain engine in TLS/Reality case".to_owned());
        }
        _ => {
            return Err("unexpected engine variant in TLS/Reality case".to_owned());
        }
    }
    Ok(
        json!({"report":format!("{report:?}"),"snapshot":format!("{snapshot:?}"),"listener_rebound":true}),
    )
}

#[test]
fn linux_dd_tls_none_dual_core_directional_halfcloses() {
    bounded_case("linux_dd_tls_none_dual_core_directional_halfcloses", || {
        let directory = case_directory("tls-none")?;
        let material_dir = directory.join("material");
        let credentials = material(&material_dir)?;
        let server_config = fixture::server_config(free_address()?, &credentials);
        let mut server = CoreOwner::start(&server_config, true, &material_dir)?;
        let client_config = fixture::client_config(free_address()?, server.address, &credentials);
        let mut client = CoreOwner::start(&client_config, false, &material_dir)?;
        mode(
            &server,
            CoreSocksExecutionMode::NativeVlessRawExperimental,
        );
        mode(&client, CoreSocksExecutionMode::NativeVlessRawExperimental);
        let outcomes = [
            directional_exchange(client.address, false)?,
            directional_exchange(client.address, true)?,
        ];
        let client = stop_client(
            &mut client,
            2,
            VlessRawBodyMode::Plain,
            VlessRawSecurity::Tls,
        )?;
        let server = stop_async_server(&mut server, 2)?;
        fixture::save(
            &directory.join("result.json"),
            &json!({"outcomes":outcomes,
            "client":client,"server":server,"server_config_sha256":fixture::sha256(server_config.to_string().as_bytes()),
            "client_config_sha256":fixture::sha256(client_config.to_string().as_bytes())}),
        )
    });
}

#[test]
fn linux_dd_reality_none_and_vision_dual_core_directional_halfcloses() {
    bounded_case(
        "linux_dd_reality_none_and_vision_dual_core_directional_halfcloses",
        || {
            let directory = case_directory("reality-none-vision")?;
            let material_dir = directory.join("material");
            material(&material_dir)?;
            for vision in [false, true] {
                let (mut observation, observation_address) = Observation::start(&material_dir)?;
                let users = if vision {
                    json!([{"uuid":fixture::UUID,"flow":VISION}])
                } else {
                    json!([{"uuid":fixture::UUID}])
                };
                let server_config = reality_server(free_address()?, observation_address, &users);
                let mut server = CoreOwner::start(&server_config, true, &material_dir)?;
                let client_config =
                    raw_client(free_address()?, server.address, true, vision, fixture::UUID);
                let mut client = CoreOwner::start(&client_config, false, &material_dir)?;
                mode(
                    &server,
                    CoreSocksExecutionMode::NativeVlessRawExperimental,
                );
                mode(&client, CoreSocksExecutionMode::NativeVlessRawExperimental);
                let outcomes = [
                    directional_exchange(client.address, false)?,
                    directional_exchange(client.address, true)?,
                ];
                let body = if vision {
                    VlessRawBodyMode::Vision
                } else {
                    VlessRawBodyMode::Plain
                };
                let client = stop_client(&mut client, 2, body, VlessRawSecurity::Reality)?;
                let server = stop_async_server(&mut server, 2)?;
                assert_eq!(observation.finish()?, 2);
                let name = if vision { "vision.json" } else { "none.json" };
                fixture::save(
                    &directory.join(name),
                    &json!({"vision":vision,"outcomes":outcomes,
                "client":client,"server":server,"outer_tls_retained":true,"inner_application":"non-TLS bytes"}),
                )?;
            }
            Ok(())
        },
    );
}

#[test]
fn reality_direct_fin_does_not_count_as_outer_tls_close_notify() {
    bounded_case(
        "reality_direct_fin_does_not_count_as_outer_tls_close_notify",
        || {
            let directory = case_directory("reality-direct-close")?;
            let material_dir = directory.join("material");
            material(&material_dir)?;
            let (reservation, server) = fixture::listener()?;
            let client = free_address()?;
            drop(reservation);
            // The shared case fills in the observation address and both users.
            let input = json!({
                "case": "mixed",
                "profile": "R-Vision",
                "server": reality_server(server, server, &json!([])),
                "client": raw_client(client, server, true, true, fixture::UUID),
            });
            let output = directory.join("result.json");
            vision_cases::run(&input, &material_dir, &output)?;
            let receipt: Value =
                serde_json::from_slice(&fs::read(output).map_err(err)?).map_err(err)?;
            // Both users exchange a genuine inner TLS 1.3 flight. Only the
            // plain user keeps the outer TLS carrier through shutdown.
            assert_eq!(receipt["server_authenticated_completed"], 2);
            assert_eq!(receipt["server_direct_read_committed"], 1);
            assert_eq!(receipt["server_direct_write_committed"], 1);
            assert_eq!(receipt["server_notify_received"], 1);
            assert_eq!(receipt["server_notify_sent"], 1);
            Ok(())
        },
    );
}

fn mixed_target() -> Result<(SocketAddr, Peer<()>), String> {
    let (listener, address) = fixture::listener()?;
    let peer = spawn_peer("linux-dd-mixed-target", move || {
        let mut socket = fixture::accept(&listener)?;
        exact(&mut socket, UP)?;
        socket.write_all(DOWN).map_err(err)?;
        exact(&mut socket, NEXT)?;
        socket.write_all(ACK).map_err(err)?;
        eof(&mut socket)?;
        socket.shutdown(Shutdown::Write).map_err(err)
    })?;
    Ok((address, peer))
}

#[test]
fn linux_dd_reality_mixed_users_overlap_exact_and_shutdown() {
    bounded_case(
        "linux_dd_reality_mixed_users_overlap_exact_and_shutdown",
        || {
            let directory = case_directory("reality-mixed")?;
            let material_dir = directory.join("material");
            material(&material_dir)?;
            let (mut observation, observation_address) = Observation::start(&material_dir)?;
            let config = reality_server(
                free_address()?,
                observation_address,
                &json!([{"uuid":fixture::UUID},{"uuid":UUID2,"flow":VISION}]),
            );
            let mut server = CoreOwner::start(&config, true, &material_dir)?;
            let mut clients = [
                CoreOwner::start(
                    &raw_client(free_address()?, server.address, true, false, fixture::UUID),
                    false,
                    &material_dir,
                )?,
                CoreOwner::start(
                    &raw_client(free_address()?, server.address, true, true, UUID2),
                    false,
                    &material_dir,
                )?,
            ];
            mode(
                &server,
                CoreSocksExecutionMode::NativeVlessRawExperimental,
            );
            let mut peers = Vec::new();
            let mut sockets = Vec::new();
            for client in &clients {
                mode(client, CoreSocksExecutionMode::NativeVlessRawExperimental);
                let (target, peer) = mixed_target()?;
                peers.push(peer);
                let mut socket = fixture::socks(client.address, target, false, UP)?;
                exact(&mut socket, DOWN)?;
                sockets.push(socket);
            }
            let held = wait_server(&server.control, |snapshot| {
                snapshot.active == 2 && snapshot.sessions_started == 2
            })?;
            assert_eq!(held.sessions_completed, 0);
            // Each authenticated flow makes a second exact roundtrip while its
            // sibling is still held on the same service Core.
            for socket in &mut sockets {
                socket.write_all(NEXT).map_err(err)?;
                exact(socket, ACK)?;
            }
            let progressed = wait_server(&server.control, |snapshot| snapshot.active == 2)?;
            assert_eq!(progressed.sessions_completed, 0);
            assert_eq!(progressed.active_peak, 2);
            for socket in &mut sockets {
                socket.shutdown(Shutdown::Write).map_err(err)?;
                eof(socket)?;
            }
            drop(sockets);
            for peer in &mut peers {
                peer.finish()?;
            }
            let none = stop_client(
                &mut clients[0],
                1,
                VlessRawBodyMode::Plain,
                VlessRawSecurity::Reality,
            )?;
            let vision = stop_client(
                &mut clients[1],
                1,
                VlessRawBodyMode::Vision,
                VlessRawSecurity::Reality,
            )?;
            let server = stop_async_server(&mut server, 2)?;
            assert_eq!(observation.finish()?, 2);
            fixture::save(
                &directory.join("result.json"),
                &json!({"held":format!("{held:?}"),
            "progressed":format!("{progressed:?}"),"none":none,"vision":vision,"server":server,
            "both_flows_exact_while_overlap":true,"inner_application":"non-TLS bytes"}),
            )
        },
    );
}

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("loopback Core fixture must not use DNS")
    }
}

fn clean_report(report: &CoreRunReport) {
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.terminal_state(), CoreLifecycleState::Stopped);
    assert!(!report.shutdown_bound_exceeded());
}

#[test]
fn linux_dd_default_and_explicit_native_freedom_exact_and_shutdown() {
    bounded_case(
        "linux_dd_default_and_explicit_native_freedom_exact_and_shutdown",
        || {
            let directory = case_directory("native-freedom")?;
            let mut outcomes = Vec::new();
            for explicit in [false, true] {
                let address = free_address()?;
                let config = json!({"general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
                "inbound":[{"tag":"local","listen":{"address":"127.0.0.1","port":address.port()},
                "protocol":"socks","settings":{"versions":["5"],"udpRelay":false}}],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}});
                let platform = PlatformNetwork::new(
                    Arc::new(AllowAllSocketPolicy),
                    PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
                );
                let builder = CoreInstanceBuilder::new(
                    parse_native_config_json(&config.to_string()).map_err(err)?,
                    NoDns,
                    FirstAddress,
                    platform.clone(),
                    fixture::policy(),
                );
                let builder = if explicit {
                    builder.with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
                } else {
                    builder
                };
                let prepared = builder.prepare().map_err(err)?;
                assert_eq!(
                    prepared.status().socks_execution_mode(),
                    CoreSocksExecutionMode::NativeVlessRawExperimental
                );
                assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
                let core = prepared.start().map_err(err)?;
                assert_eq!(
                    core.status().socks_execution_mode(),
                    CoreSocksExecutionMode::NativeVlessRawExperimental
                );
                assert_eq!(core.status().state(), CoreLifecycleState::Running);
                let exchange = directional_exchange(address, false)?;
                let report = core.shutdown().map_err(err)?;
                clean_report(&report);
                assert_eq!(report.socks_execution_mode(), CoreSocksExecutionMode::NativeVlessRawExperimental);
                assert_eq!(report.dispatcher().established(), 1);
                assert_eq!(report.dispatcher().failed(), 0);
                let counters = &report.native_raw_socks().unwrap().snapshot;
                assert_eq!((counters.active, counters.handshakes), (0, 0));
                drop(TcpListener::bind(address).map_err(err)?);
                outcomes.push(json!({"explicit":explicit,"exchange":exchange,"listener_rebound":true,"report":format!("{report:?}")}));
            }
            fixture::save(
                &directory.join("result.json"),
                &json!({"outcomes":outcomes}),
            )
        },
    );
}

