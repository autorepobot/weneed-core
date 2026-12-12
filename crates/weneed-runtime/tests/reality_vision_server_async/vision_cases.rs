// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registered local double-Core directional and negative qualification.
//! Whole-flight/fragment cases are real end-to-end TLS wire receipts; the
//! deterministic classifier commit barrier is a separate captured-flight test.

use super::fixture::{self, CoreOwner, IO, err, save};
use super::inner::{AppSocket, TlsConfigs, WireTotals};
use super::runtime_api::*;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const HALF_CLOSE_DELAY: Duration = Duration::from_millis(1200);
const WARM_UP: &[u8] = b"real-inner-warmup-up";
const WARM_DOWN: &[u8] = b"real-inner-warmup-down";
const SERVER_FIRST: &[u8] = b"server-first-before-any-app-up";
const MIXED_VISION_UUID: &str = "10213243-5465-7687-98a9-bacbdcedfe0f";
const PAYLOAD_BYTES: usize = 32 * 1024;

#[derive(Default)]
struct FailureDiagnostics {
    stage: String,
    cores: Vec<CoreDiagnostic>,
    targets: Vec<Value>,
    consumed_records: Vec<String>,
    progress: Vec<(String, Progress)>,
}

struct CoreDiagnostic {
    role: String,
    address: SocketAddr,
    control: CoreControl,
    queries: Arc<Mutex<Vec<String>>>,
    before_cleanup: Option<Value>,
}

type Diagnostics = Arc<Mutex<FailureDiagnostics>>;
type Progress = Arc<Mutex<String>>;

fn stage(diagnostics: &Diagnostics, value: &str) {
    value.clone_into(&mut diagnostics.lock().unwrap().stage);
}

fn progress(diagnostics: &Diagnostics, role: String) -> Progress {
    let progress = Arc::new(Mutex::new("not-started".to_owned()));
    diagnostics.lock().unwrap().progress.push((role, Arc::clone(&progress)));
    progress
}

fn at<T>(progress: &Progress, phase: &str, operation: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    phase.clone_into(&mut progress.lock().unwrap());
    operation().map_err(|error| format!("{phase}: {error}"))
}

// This metadata-only guard is declared after its CoreOwner. Its Drop therefore
// samples the actual original snapshots before error unwinding stops that Core.
// A retained control then supplies a second snapshot after all owners have left.
struct CoreReceipt {
    diagnostics: Diagnostics,
    index: usize,
    control: CoreControl,
    queries: Arc<Mutex<Vec<String>>>,
}

fn core_checkpoint(control: &CoreControl, queries: &Mutex<Vec<String>>) -> Value {
    json!({
        "status_debug":format!("{:?}", control.status()),
        "raw_client_snapshot_debug":control.native_raw_socks_snapshot().map(|snapshot| format!("{snapshot:?}")),
        "raw_server_snapshot_debug":control.native_vless_server_snapshot().map(|snapshot| format!("{snapshot:?}")),
        "resolver_queries":queries.lock().unwrap().clone(),
    })
}

impl CoreReceipt {
    fn new(owner: &CoreOwner, role: String, diagnostics: &Diagnostics) -> Self {
        let mut state = diagnostics.lock().unwrap();
        let index = state.cores.len();
        state.cores.push(CoreDiagnostic {
            role, address: owner.address, control: owner.control.clone(),
            queries: Arc::clone(&owner.resolver_queries), before_cleanup: None,
        });
        Self { diagnostics: Arc::clone(diagnostics), index, control: owner.control.clone(),
            queries: Arc::clone(&owner.resolver_queries) }
    }
}

impl Drop for CoreReceipt {
    fn drop(&mut self) {
        let checkpoint = core_checkpoint(&self.control, &self.queries);
        self.diagnostics.lock().unwrap().cores[self.index].before_cleanup = Some(checkpoint);
    }
}

struct TargetReceipt {
    worker: Option<JoinHandle<Result<Value, String>>>,
    diagnostics: Diagnostics,
    progress: Progress,
    address: SocketAddr,
    wire: Arc<WireTotals>,
}

impl TargetReceipt {
    fn finish(&mut self) -> Result<Value, String> {
        let result = self.worker.take().ok_or("target helper already joined")?.join()
            .map_err(|_| "business target helper panicked".to_owned())
            .and_then(|result| result);
        self.diagnostics.lock().unwrap().targets.push(json!({
            "address":self.address,"stage":self.progress.lock().unwrap().clone(),
            "result":result.as_ref().ok(),"error":result.as_ref().err(),
            "wire_totals":self.wire.snapshot(),"wire_receipts":self.wire.traces(),
        }));
        result
    }
}

impl Drop for TargetReceipt {
    fn drop(&mut self) {
        if self.worker.is_some() { let _ = self.finish(); }
    }
}

fn save_failure(input: &Value, output: &Path, diagnostics: &Diagnostics, error: &str) -> Result<(), String> {
    let state = diagnostics.lock().unwrap();
    let cores: Vec<Value> = state.cores.iter().map(|core| json!({
        "role":core.role,"address":core.address,"before_cleanup":core.before_cleanup,
        "after_cleanup":core_checkpoint(&core.control, &core.queries),
        // The success validator owns its drained records. On failure retain
        // both records already consumed there and the remaining original ones.
        "remaining_native_records_debug":core.control.drain_native_raw_socks_sessions()
            .into_iter().map(|record| format!("{record:?}")).collect::<Vec<_>>(),
    })).collect();
    save(&output.with_extension("failure.json"), &json!({
        "failed":true,"case":input["case"],"profile":input["profile"],"domain":input["domain"],
        "stage":state.stage,"error":error,"cores":cores,"targets":state.targets,
        "endpoint_progress":state.progress.iter().map(|(role, progress)|
            json!({"role":role,"stage":progress.lock().unwrap().clone()})).collect::<Vec<_>>(),
        "consumed_native_records_debug":state.consumed_records,
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case { WholeFlight, Fragment, Tls12, NonTls, UploadHalfClose, DownloadHalfClose, ServerFirst, SocksPipeline, Mixed }

impl Case {
    fn parse(name: &str) -> Result<Self, String> {
        match name {
            "tls13-wholeflight" => Ok(Self::WholeFlight),
            "tls13-fragment" => Ok(Self::Fragment),
            "tls12" => Ok(Self::Tls12),
            "non-tls" => Ok(Self::NonTls),
            "upload-halfclose" => Ok(Self::UploadHalfClose),
            "download-halfclose" => Ok(Self::DownloadHalfClose),
            "server-first" => Ok(Self::ServerFirst),
            "socks-pipeline" => Ok(Self::SocksPipeline),
            "mixed" => Ok(Self::Mixed),
            _ => Err(format!("unknown Reality application case {name}")),
        }
    }
    fn plain(self) -> bool { matches!(self, Self::NonTls | Self::SocksPipeline) }
}

fn inner_configs(material: &Path, case: Case) -> Result<TlsConfigs, String> {
    if case != Case::Tls12 {
        let mut configs = TlsConfigs::load(material, false)?;
        if case == Case::Fragment {
            Arc::make_mut(&mut configs.client).max_fragment_size = Some(1024);
            Arc::make_mut(&mut configs.server).max_fragment_size = Some(1024);
        }
        return Ok(configs);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read(material.join("root.der")).map_err(err)?)).map_err(err)?;
    let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12]).map_err(err)?
        .with_root_certificates(roots).with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12]).map_err(err)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(fs::read(material.join("leaf.der")).map_err(err)?)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(material.join("key.der")).map_err(err)?)),
        ).map_err(err)?;
    server.send_tls13_tickets = 0;
    Ok(TlsConfigs { client: Arc::new(client), server: Arc::new(server) })
}

fn exact_read(socket: &mut AppSocket, expected: &[u8]) -> Result<(), String> {
    let mut bytes = vec![0; expected.len()];
    socket.read_exact(&mut bytes).map_err(err)?;
    if bytes != expected { return Err("application content mismatch".into()); }
    Ok(())
}

fn eof(socket: &mut AppSocket) -> Result<(), String> {
    let mut byte = [0; 1];
    if socket.read(&mut byte).map_err(err)? != 0 { return Err("unexpected application bytes before EOF".into()); }
    // TLS plaintext zero alone is insufficient: confirm the original app TCP
    // FIN after the genuine inner close_notify, including the Direct carrier.
    socket.raw_eof()
}

fn negotiated(socket: &AppSocket, case: Case) -> Result<(), String> {
    let version = match socket {
        AppSocket::Client(stream) => stream.conn.protocol_version(),
        AppSocket::Server(stream) => stream.conn.protocol_version(),
        AppSocket::Plain(_) => None,
    };
    let expected = if case.plain() { None } else if case == Case::Tls12 {
        Some(rustls::ProtocolVersion::TLSv1_2)
    } else { Some(rustls::ProtocolVersion::TLSv1_3) };
    if version != expected { return Err(format!("inner TLS version mismatch: {version:?}")); }
    Ok(())
}

fn peer_session(mut socket: AppSocket, case: Case, pipeline: &[u8], progress: &Progress) -> Result<Value, String> {
    let up = vec![0x53; PAYLOAD_BYTES];
    let down = vec![0xa7; PAYLOAD_BYTES];
    if case == Case::ServerFirst {
        at(progress, "target:server-first-write", || socket.write_all(SERVER_FIRST).map_err(err))?;
        at(progress, "target:server-first-flush", || socket.flush().map_err(err))?;
    }
    if !pipeline.is_empty() { at(progress, "target:pipeline-prefix-read", || exact_read(&mut socket, pipeline))?; }
    at(progress, "target:warm-up-read", || exact_read(&mut socket, WARM_UP))?;
    at(progress, "target:warm-down-write", || socket.write_all(WARM_DOWN).map_err(err))?;
    at(progress, "target:warm-down-flush", || socket.flush().map_err(err))?;
    at(progress, "target:negotiated-version", || negotiated(&socket, case))?;
    let delay = match case {
        Case::DownloadHalfClose => {
            at(progress, "target:download-write", || socket.write_all(&down).map_err(err))?;
            at(progress, "target:write-shutdown", || socket.shutdown(Shutdown::Write).map_err(err))?;
            let began = Instant::now();
            at(progress, "target:delayed-upload-read", || exact_read(&mut socket, &up))?;
            at(progress, "target:upload-eof", || eof(&mut socket))?;
            began.elapsed().as_millis()
        }
        Case::UploadHalfClose => {
            at(progress, "target:upload-read", || exact_read(&mut socket, &up))?;
            at(progress, "target:upload-eof", || eof(&mut socket))?;
            let began = Instant::now();
            thread::sleep(HALF_CLOSE_DELAY);
            at(progress, "target:delayed-download-write", || socket.write_all(&down).map_err(err))?;
            at(progress, "target:write-shutdown", || socket.shutdown(Shutdown::Write).map_err(err))?;
            began.elapsed().as_millis()
        }
        _ => {
            at(progress, "target:upload-read", || exact_read(&mut socket, &up))?;
            at(progress, "target:download-write", || socket.write_all(&down).map_err(err))?;
            at(progress, "target:download-flush", || socket.flush().map_err(err))?;
            at(progress, "target:upload-eof", || eof(&mut socket))?;
            at(progress, "target:write-shutdown", || socket.shutdown(Shutdown::Write).map_err(err))?;
            0
        }
    };
    Ok(json!({"exact":true,"inner_tls":format!("{case:?}"),"delay_ms":delay,"orderly_raw_eof":true}))
}

fn client_session(mut socket: AppSocket, case: Case, progress: &Progress) -> Result<Value, String> {
    let up = vec![0x53; PAYLOAD_BYTES];
    let down = vec![0xa7; PAYLOAD_BYTES];
    if case == Case::ServerFirst { at(progress, "client:server-first-read", || exact_read(&mut socket, SERVER_FIRST))?; }
    at(progress, "client:warm-up-write", || socket.write_all(WARM_UP).map_err(err))?;
    at(progress, "client:warm-up-flush", || socket.flush().map_err(err))?;
    at(progress, "client:warm-down-read", || exact_read(&mut socket, WARM_DOWN))?;
    at(progress, "client:negotiated-version", || negotiated(&socket, case))?;
    let delay = match case {
        Case::DownloadHalfClose => {
            at(progress, "client:download-read", || exact_read(&mut socket, &down))?;
            at(progress, "client:download-eof", || eof(&mut socket))?;
            let began = Instant::now();
            thread::sleep(HALF_CLOSE_DELAY);
            at(progress, "client:delayed-upload-write", || socket.write_all(&up).map_err(err))?;
            at(progress, "client:write-shutdown", || socket.shutdown(Shutdown::Write).map_err(err))?;
            began.elapsed().as_millis()
        }
        Case::UploadHalfClose => {
            at(progress, "client:upload-write", || socket.write_all(&up).map_err(err))?;
            at(progress, "client:write-shutdown", || socket.shutdown(Shutdown::Write).map_err(err))?;
            let began = Instant::now();
            at(progress, "client:delayed-download-read", || exact_read(&mut socket, &down))?;
            at(progress, "client:download-eof", || eof(&mut socket))?;
            began.elapsed().as_millis()
        }
        _ => {
            at(progress, "client:upload-write", || socket.write_all(&up).map_err(err))?;
            at(progress, "client:upload-flush", || socket.flush().map_err(err))?;
            at(progress, "client:download-read", || exact_read(&mut socket, &down))?;
            at(progress, "client:write-shutdown", || socket.shutdown(Shutdown::Write).map_err(err))?;
            at(progress, "client:download-eof", || eof(&mut socket))?;
            0
        }
    };
    Ok(json!({"exact":true,"delay_ms":delay,"orderly_raw_eof":true}))
}

struct Observation {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<usize, String>>>,
}
impl Observation {
    fn start(listener: TcpListener, configs: TlsConfigs) -> Result<Self, String> {
        listener.set_nonblocking(true).map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new().name("rv-case-observation".into()).spawn(move || {
            let mut flights = 0;
            let totals = Arc::new(WireTotals::default());
            while !worker_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let mut socket = AppSocket::server(socket, Arc::clone(&configs.server), Arc::clone(&totals))?;
                        let mut byte = [0; 1];
                        let result = socket.read(&mut byte);
                        if !socket.observation_flight_abandoned() {
                            return Err(format!("unexpected observation outcome: {result:?}"));
                        }
                        flights += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                    Err(error) => return Err(err(error)),
                }
            }
            Ok(flights)
        }).map_err(err)?;
        Ok(Self { stop, worker: Some(worker) })
    }
    fn finish(&mut self) -> Result<usize, String> {
        self.stop.store(true, Ordering::SeqCst);
        self.worker.take().ok_or("observation already joined")?.join()
            .map_err(|_| "observation helper panicked".to_owned())?
    }
}
impl Drop for Observation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

fn server_config(template: &Value, observation: SocketAddr, mixed: bool, vision: bool, domain: bool) -> Result<Value, String> {
    let mut config = template.clone();
    if !config["inbound"][0]["listen"]["port"].as_u64().is_some_and(|port| port > 0 && u16::try_from(port).is_ok()) {
        return Err("server template requires an allocated nonzero port".into());
    }
    config["inbound"][0]["security"]["settings"]["dest"] = json!(observation.to_string());
    config["inbound"][0]["settings"]["users"] = if mixed {
        json!([{"uuid":fixture::UUID},{"uuid":MIXED_VISION_UUID,"flow":"vision"}])
    } else if vision { json!([{"uuid":fixture::UUID,"flow":"vision"}]) }
    else { json!([{"uuid":fixture::UUID}]) };
    if domain && config.get("dns").is_none() {
        // Use configured hosts DNS so this fixture stays entirely local.
        config["dns"] = json!({"resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"target.test":"127.0.0.1"}}}],"final":"hosts"});
    }
    Ok(config)
}

fn client_config(template: &Value, server: SocketAddr, uuid: &str, vision: bool) -> Result<Value, String> {
    let mut config = template.clone();
    if !config["inbound"][0]["listen"]["port"].as_u64().is_some_and(|port| port > 0 && u16::try_from(port).is_ok()) {
        return Err("client template requires an allocated nonzero port".into());
    }
    config["outbound"][0]["server"]["address"] = json!("127.0.0.1");
    config["outbound"][0]["server"]["port"] = json!(server.port());
    let settings = &mut config["outbound"][0]["settings"];
    settings["uuid"] = json!(uuid);
    let object = settings.as_object_mut().ok_or("client VLESS settings object absent")?;
    if vision { object.insert("flow".into(), json!("vision")); }
    else { object.remove("flow"); }
    Ok(config)
}

fn record(owner: &CoreOwner, peer: SocketAddr, direct: bool, diagnostics: &Diagnostics) -> Result<Value, String> {
    let deadline = Instant::now() + IO;
    loop {
        if let Some(record) = owner.control.drain_native_raw_socks_sessions().into_iter().next() {
            diagnostics.lock().unwrap().consumed_records.push(format!("{record:?}"));
            if record.peer_addr != peer { return Err("unexpected client record peer".into()); }
            if record.report.result != Ok(AsyncRawSocksSessionTermination::DirectionsClosed) {
                return Err(format!("raw session failed: {:?}", record.report.result));
            }
            let io = &record.report.io;
            if io.reality_direct_read_committed != direct || io.reality_direct_write_committed != direct {
                return Err(format!("actual Direct flags differ from expected {direct}: read={} write={}",
                    io.reality_direct_read_committed, io.reality_direct_write_committed));
            }
            if direct && (io.reality_direct_read_bytes == 0 || io.reality_direct_write_accepted_bytes == 0) {
                return Err("Direct requests had no successful raw bytes".into());
            }
            if !direct && (io.reality_direct_read_bytes != 0 || io.reality_direct_write_accepted_bytes != 0) {
                return Err("negative control unexpectedly accepted raw bytes".into());
            }
            return Ok(json!({"id":record.id,"completed":true,
                "direct_read":io.reality_direct_read_committed,"direct_write":io.reality_direct_write_committed,
                "raw_read_bytes":io.reality_direct_read_bytes,"raw_write_accepted_bytes":io.reality_direct_write_accepted_bytes,
                "body_mode":format!("{:?}",io.body_mode),"tls_version":io.negotiated_tls_version}));
        }
        if Instant::now() >= deadline { return Err("native raw terminal record deadline".into()); }
        thread::sleep(Duration::from_millis(5));
    }
}

fn equal_wire(client: &WireTotals, target: &WireTotals, pipeline: bool) -> Result<Value, String> {
    let client = client.traces();
    let target = target.traces();
    if client.len() != 1 || target.len() != 1 { return Err("one wire receipt per endpoint required".into()); }
    let (client, target) = (&client[0], &target[0]);
    if client["read"] != target["written"] || client["read_sha256"] != target["written_sha256"] {
        return Err("download TLS wire receipt differs".into());
    }
    if !pipeline && (client["written"] != target["read"] || client["written_sha256"] != target["read_sha256"]) {
        return Err("upload TLS wire receipt differs".into());
    }
    Ok(json!({"client":client,"target":target,"cross_direction_exact":!pipeline,
        "pipeline_prefix_outside_wire_receipt":pipeline}))
}

pub(super) fn run(input: &Value, material: &Path, output: &Path) -> Result<(), String> {
    let diagnostics = Arc::new(Mutex::new(FailureDiagnostics::default()));
    let result = run_case(input, material, output, &diagnostics);
    if let Err(error) = &result {
        // The original failure remains the return value. Receipt I/O failure
        // is additional context and cannot replace the first actual failure.
        if let Err(receipt_error) = save_failure(input, output, &diagnostics, error) {
            return Err(format!("{error}; failure receipt could not be saved: {receipt_error}"));
        }
    }
    result
}

// Keep the ordered two-Core case and cleanup in one auditable fixture transaction.
#[allow(clippy::too_many_lines, reason = "end-to-end Vision interop case runner executes config preparation, peer launch, traffic verification, and teardown sequentially")]
fn run_case(input: &Value, material: &Path, output: &Path, diagnostics: &Diagnostics) -> Result<(), String> {
    stage(diagnostics, "parse-case-and-inner-tls-configs");
    let name = input["case"].as_str().ok_or("missing case")?;
    let case = Case::parse(name)?;
    let vision = match input["profile"].as_str().ok_or("missing profile")? {
        "R-Plain" => false, "R-Vision" => true,
        _ => return Err("profile must be R-Plain or R-Vision".into()),
    };
    let mixed = case == Case::Mixed;
    let domain = input["domain"].as_bool().unwrap_or(false);
    let configs = inner_configs(material, case)?;
    stage(diagnostics, "observation-helper-start");
    let (observation_listener, observation_address) = fixture::listener()?;
    let observation_configs = TlsConfigs::load(material, true)?;
    let mut observation = Observation::start(observation_listener, observation_configs)?;
    let server_config = server_config(&input["server"], observation_address, mixed, vision, domain)?;
    stage(diagnostics, "server-core-start");
    let mut server = CoreOwner::start(&server_config, true, material)?;
    let _server_receipt = CoreReceipt::new(&server, "server".to_owned(), diagnostics);
    stage(diagnostics, "server-core-reality-ready");
    let ready_deadline = Instant::now() + IO;
    while server.control.native_vless_server_snapshot().and_then(|snapshot| snapshot.reality).is_none() {
        if Instant::now() >= ready_deadline { return Err("actual async Reality Core owner readiness deadline".into()); }
        thread::sleep(Duration::from_millis(5));
    }
    let users = if mixed { vec![(fixture::UUID, false),(MIXED_VISION_UUID, true)] }
        else { vec![(fixture::UUID, vision)] };
    let mut receipts = Vec::new();
    let mut expected_direct_sessions = 0;
    for (uuid, user_vision) in users {
        let user_role = if user_vision { "vision" } else { "plain" };
        let actual_case = if mixed { Case::WholeFlight } else { case };
        stage(diagnostics, "business-target-helper-start");
        let (target_listener, target_address) = fixture::listener()?;
        let target_wire = Arc::new(WireTotals::default());
        let peer_wire = Arc::clone(&target_wire);
        let peer_configs = configs.clone();
        let pipeline = if actual_case == Case::SocksPipeline { b"pipeline-prefix-once".as_slice() } else { &[] };
        let target_progress = progress(diagnostics, format!("target-{user_role}"));
        let worker_progress = Arc::clone(&target_progress);
        let worker = thread::Builder::new().name("rv-case-business-target".into()).spawn(move || {
            let socket = at(&worker_progress, "target:tcp-accept", || fixture::accept(&target_listener))?;
            let socket = at(&worker_progress, "target:inner-socket-create", || {
                if actual_case.plain() { AppSocket::plain(socket, peer_wire) }
                else { AppSocket::server(socket, peer_configs.server, peer_wire) }
            })?;
            peer_session(socket, actual_case, pipeline, &worker_progress)
        }).map_err(err)?;
        // Join the bounded original helper on both success and early failure.
        let mut peer = TargetReceipt { worker: Some(worker), diagnostics: Arc::clone(diagnostics),
            progress: target_progress, address: target_address, wire: Arc::clone(&target_wire) };
        stage(diagnostics, "client-core-start");
        let mut client = CoreOwner::start(&client_config(&input["client"], server.address, uuid, user_vision)?, false, material)?;
        let _client_receipt = CoreReceipt::new(&client, format!("client-{user_role}"), diagnostics);
        let client_progress = progress(diagnostics, format!("client-{user_role}"));
        stage(diagnostics, "client-socks-connect-request-and-reply");
        let socket = at(&client_progress, "client:socks-connect-request-and-reply", ||
            fixture::socks(client.address, target_address, domain, pipeline))?;
        let peer_address = socket.local_addr().map_err(err)?;
        let client_wire = Arc::new(WireTotals::default());
        let socket = at(&client_progress, "client:inner-socket-create", || {
            if actual_case.plain() { AppSocket::plain(socket, Arc::clone(&client_wire)) }
            else { AppSocket::client(socket, Arc::clone(&configs.client), Arc::clone(&client_wire)) }
        })?;
        stage(diagnostics, "bidirectional-application");
        let client_result = client_session(socket, actual_case, &client_progress);
        let peer_result = peer.finish();
        client_result.as_ref().map_err(Clone::clone)?;
        peer_result.as_ref().map_err(Clone::clone)?;
        let expected_direct = user_vision && !actual_case.plain() && actual_case != Case::Tls12;
        expected_direct_sessions += usize::from(expected_direct);
        stage(diagnostics, "client-native-terminal-record");
        let native_record = record(&client, peer_address, expected_direct, diagnostics)?;
        stage(diagnostics, "exact-inner-wire-receipts");
        let wire = equal_wire(&client_wire, &target_wire, !pipeline.is_empty())?;
        stage(diagnostics, "client-core-shutdown");
        let client_report = client.shutdown()?;
        receipts.push(json!({"vision_user":user_vision,"record":native_record,
            "client":client_result?,"target":peer_result?,"wire":wire,
            "client_cleanup":client_report.cleanup_failures().is_empty()}));
    }
    stage(diagnostics, "server-core-shutdown");
    let server_report = server.shutdown()?;
    stage(diagnostics, "server-terminal-snapshot-and-helper-join");
    let raw = server.control.native_vless_server_snapshot().ok_or("raw executor snapshot absent")?;
    let reality = raw.reality.as_ref().ok_or("Reality snapshot absent")?;
    let flights = observation.finish()?;
    if flights == 0 { return Err("no genuine observation TLS flight".into()); }
    if reality.authenticated_failed != 0 || reality.authenticated_cancelled != 0 {
        return Err("successful application case ended as server failure/cancellation".into());
    }
    if reality.authenticated_completed != receipts.len() || raw.sessions_completed != receipts.len()
        || raw.vless_responses_flushed != receipts.len()
        || raw.active != 0 || raw.handshakes != 0 || raw.raw_io != 0 || raw.worker_threads != 0
        || raw.tasks_started != raw.tasks_finished || raw.tasks_finished != raw.tasks_joined
    {
        return Err("server terminal outcomes or owner conservation differ".into());
    }
    if reality.direct_read_committed != expected_direct_sessions
        || reality.direct_write_committed != expected_direct_sessions
        || (expected_direct_sessions > 0 && (reality.direct_raw_read_bytes == 0 || reality.direct_raw_write_accepted_bytes == 0))
        || (expected_direct_sessions == 0 && (reality.direct_raw_read_bytes != 0 || reality.direct_raw_write_accepted_bytes != 0))
    {
        return Err("server actual Direct direction facts differ from expected sessions".into());
    }
    let resolver_queries = server.resolver_queries.lock().unwrap().clone();
    if domain && (!resolver_queries.is_empty() || diagnostics.lock().unwrap().cores.iter()
        .filter(|core| core.role.starts_with("client-"))
        .any(|core| !core.queries.lock().unwrap().is_empty())) {
        return Err("configured domain case unexpectedly used the injected legacy resolver".into());
    }
    stage(diagnostics, "save-success-receipt");
    save(output, &json!({"case":name,"profile":input["profile"],"domain":domain,
        "domain_resolution":if domain { Some("configured-server-dns") } else { None },
        "server_dns_fixture":server_config.get("dns"),
        "resolver_queries":resolver_queries,"receipts":receipts,
        "observation_flights":flights,"server_sessions_started":raw.sessions_started,
        "response_flushed":raw.vless_responses_flushed,
        "server_notify_sent":raw.close_notify_sent,"server_notify_received":raw.close_notify_received,
        "server_tcp_write_shutdown":raw.tcp_write_shutdowns,
        "server_authenticated_completed":reality.authenticated_completed,
        "server_direct_read_committed":reality.direct_read_committed,
        "server_direct_write_committed":reality.direct_write_committed,
        "server_direct_raw_read_bytes":reality.direct_raw_read_bytes,
        "server_direct_raw_write_accepted_bytes":reality.direct_raw_write_accepted_bytes,
        "server_cleanup":server_report.cleanup_failures().is_empty(),
        "classification_commit_control_is_separate":true}))
}
