// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registered genuine TLS reset and concurrent 2 MiB application controls.
//! This file is imported into `tests/raw_tls_native` only after source freeze.
use super::{fixture::*, runtime_api::*};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;

const LARGE_BYTES: usize = 2 * 1024 * 1024;
const FRAGMENTS: &[usize] = &[1, 3, 257, 4093, 16387, 65521];
const HOLD_MIN: Duration = Duration::from_millis(200);
const HOLD_MAX: Duration = Duration::from_secs(2);
const RECEIVE_BUFFER: usize = 4096;
const OBSERVE_REPLAY: Duration = Duration::from_millis(100);
const RECEIPT_ACK: &[u8] = b"K";
const UPLOAD_SEED: u64 = 0x3927_0928_0000_0001;
const DOWNLOAD_SEED: u64 = 0xb627_0928_0000_0001;

pub(super) fn run() -> Result<(), String> {
    let selected = std::env::var("WENEED_RAW_TLS_TRAFFIC").map_err(err)?;
    if !["client-rst", "big-duplex"].contains(&selected.as_str()) {
        return Err("unknown registered TLS traffic case".to_owned());
    }
    let directory = case_directory()?;
    // Persist fixed parameters before creating any test Core or peer socket.
    save(
        &directory.join("traffic-case.json"),
        &json!({
            "case":selected,"bytes_each_large_direction":LARGE_BYTES,"fragment_cycle":FRAGMENTS,
            "receiver_hold_min_ms":HOLD_MIN.as_millis(),"receiver_hold_max_ms":HOLD_MAX.as_millis(),
            "fixture_receive_buffer_request":RECEIVE_BUFFER,"io_seconds":IO.as_secs(),
            "reset_extra_connection_observation_ms":OBSERVE_REPLAY.as_millis(),
        "max_big_fixture_helpers":4,"payload_algorithm":"xorshift64 fixed low-byte stream",
        "upload_seed":format!("{UPLOAD_SEED:016x}"),"download_seed":format!("{DOWNLOAD_SEED:016x}"),
        "source":std::env::var("WENEED_RAW_TLS_SOURCE").ok()
        }),
    )?;
    let material = Material::generate(&directory)?;
    let outcome = match selected.as_str() {
        "client-rst" => client_rst(&material, &directory),
        "big-duplex" => big_duplex(&material, &directory),
        _ => unreachable!("selection checked"),
    };
    save(
        &directory.join("traffic-result.json"),
        &json!({
            "case":selected,"pass":outcome.is_ok(),"error":outcome.as_ref().err(),"facts":outcome.as_ref().ok()
        }),
    )?;
    outcome.map(|_| ())
}

fn require(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

struct Cleanup {
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<Vec<TcpStream>>>,
    controls: Arc<Vec<CoreControl>>,
    first_error: Arc<Mutex<Option<String>>>,
    armed: bool,
}
impl Cleanup {
    fn new(controls: Vec<CoreControl>) -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            sockets: Arc::new(Mutex::new(Vec::new())),
            controls: Arc::new(controls),
            first_error: Arc::new(Mutex::new(None)),
            armed: true,
        }
    }
    fn cancel(&mut self) {
        self.worker().cancel();
    }
    fn worker(&self) -> WorkerAbort {
        WorkerAbort {
            stop: Arc::clone(&self.stop),
            sockets: Arc::clone(&self.sockets),
            controls: Arc::clone(&self.controls),
            first_error: Arc::clone(&self.first_error),
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
        self.sockets.lock().unwrap().clear();
    }
}

#[derive(Clone)]
struct WorkerAbort {
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<Vec<TcpStream>>>,
    controls: Arc<Vec<CoreControl>>,
    first_error: Arc<Mutex<Option<String>>>,
}
impl WorkerAbort {
    fn cancel(&self) {
        self.stop.store(true, Ordering::Release);
        for control in self.controls.iter() {
            control.request_shutdown();
        }
        for socket in self.sockets.lock().unwrap().drain(..) {
            let _shutdown = socket.shutdown(Shutdown::Both);
        }
    }
    fn track<T>(&self, result: Result<T, String>) -> Result<T, String> {
        if let Err(error) = &result {
            self.first_error
                .lock()
                .unwrap()
                .get_or_insert_with(|| error.clone());
            self.cancel();
        }
        result
    }
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.armed {
            self.cancel();
        }
    }
}

fn own_fixture_socket(abort: &WorkerAbort, socket: &TcpStream) -> Result<(), String> {
    let mut sockets = abort.sockets.lock().unwrap();
    require(
        !abort.stop.load(Ordering::Acquire),
        "fixture stopped before socket registration",
    )?;
    require(
        sockets.len() < 2,
        "fixture socket cleanup registry exceeded two owners",
    )?;
    sockets.push(socket.try_clone().map_err(err)?);
    Ok(())
}

fn accept_stoppable(listener: &TcpListener, stop: &AtomicBool) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).map_err(err)?;
    let deadline = Instant::now() + IO;
    loop {
        require(
            !stop.load(Ordering::Acquire),
            "fixture stopped before accept",
        )?;
        match listener.accept() {
            Ok((socket, _)) => {
                bound(&socket)?;
                return Ok(socket);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(err(error)),
        }
    }
}

fn tls_server_config(material: &Material) -> Result<Arc<ServerConfig>, String> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(err)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(material.cert_der.clone())],
        PrivatePkcs8KeyDer::from(material.key_der.clone()).into(),
    )
    .map_err(err)?;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(config))
}

fn rst_peer(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    target: SocketAddr,
    stop: &AtomicBool,
) -> Result<Value, String> {
    let socket = accept_stoppable(&listener, stop)?;
    let local = socket.local_addr().map_err(err)?;
    let remote = socket.peer_addr().map_err(err)?;
    let mut tls = rustls::StreamOwned::new(ServerConnection::new(config).map_err(err)?, socket);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(err)?;
    }
    require(
        tls.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "RST peer did not finish genuine TLS1.3",
    )?;
    let core_plan = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "rst-peer",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"users": [{"uuid": UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .map_err(err)?;
    let plan = core_plan.inbounds()[0]
        .vless()
        .ok_or_else(|| "missing VLESS inbound plan".to_owned())?;
    let inbound = VlessInboundRuntime::from_plan(plan).map_err(err)?;
    let accepted = inbound.accept(tls).map_err(err)?;
    let destination = accepted
        .request()
        .destination()
        .ok_or("missing VLESS target")?;
    require(
        destination.port == target.port()
            && destination.address == weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
        "RST peer received a different target",
    )?;
    let VlessTransport::Plain(mut tls) = accepted.send_response().map_err(err)?.into_inner() else {
        return Err("RST fixture expected basic VLESS".to_owned());
    };
    tls.flush().map_err(err)?;
    let mut upload = vec![0; UP.len()];
    tls.read_exact(&mut upload).map_err(err)?;
    require(upload == UP, "RST prelude upload differs")?;
    tls.write_all(DOWN).map_err(err)?;
    tls.flush().map_err(err)?;
    let mut receipt = [0; 1];
    tls.read_exact(&mut receipt).map_err(err)?;
    require(
        receipt.as_slice() == RECEIPT_ACK,
        "RST prelude receipt ACK differs",
    )?;
    let sock_ref = socket2::SockRef::from(&tls.sock);
    sock_ref.set_linger(Some(Duration::ZERO)).map_err(err)?;
    require(
        sock_ref.linger().map_err(err)? == Some(Duration::ZERO),
        "outer socket did not retain linger=0",
    )?;
    // Drop this original socket without shutdown/close_notify: the peer must
    // observe the actual reset, not a graceful TLS or TCP direction end.
    drop(tls);
    let began = Instant::now();
    let mut extra_connections = 0;
    while began.elapsed() < OBSERVE_REPLAY {
        match listener.accept() {
            Ok((socket, _)) => {
                extra_connections += 1;
                drop(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(err(error)),
        }
    }
    require(
        extra_connections == 0,
        "Native client reconnected after an outer TLS RST",
    )?;
    drop(listener);
    Ok(
        json!({"local":local,"remote":remote,"actual_tls13":true,"vless_authenticated":true,
        "received_uplink":upload.len()+receipt.len(),"sent_downlink":DOWN.len(),"outer_linger_zero":true,
        "close_notify_sent":false,"extra_connections":extra_connections,"observation_ms":began.elapsed().as_millis()}),
    )
}

#[allow(clippy::too_many_lines, reason = "Keep the genuine reset, original owners, and first-error evidence in one registered case")]
fn client_rst(material: &Material, directory: &Path) -> Result<Value, String> {
    let (peer_listener, peer_address) = listener()?;
    let (reservation, client_address) = listener()?;
    let (target, target_address) = listener()?;
    drop(reservation);
    let mut client = CoreOwner::start(
        &client_config(client_address, peer_address, material),
        false,
    )?;
    let config = tls_server_config(material)?;
    let mut cleanup = Cleanup::new(vec![client.control.clone()]);
    let peer_abort = cleanup.worker();
    let (application, peer_result) = thread::scope(|scope| {
        let peer = scope.spawn(move || {
            peer_abort.track(rst_peer(
                peer_listener,
                config,
                target_address,
                &peer_abort.stop,
            ))
        });
        let application = cleanup.worker().track((|| {
            let mut socket = socks(client.address, target_address, false, &[])?;
            own_fixture_socket(&cleanup.worker(), &socket)?;
            socket.write_all(UP).map_err(err)?;
            let mut downlink = vec![0; DOWN.len()];
            socket.read_exact(&mut downlink).map_err(err)?;
            require(downlink == DOWN, "RST prelude downlink differs")?;
            socket.write_all(RECEIPT_ACK).map_err(err)?;
            let termination = match socket.read(&mut [0; 1]) {
                Ok(0) => "local SOCKS EOF after outer failure".to_owned(),
                Ok(_) => return Err("RST prelude produced additional bytes".to_owned()),
                Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => return Err(format!("outer reset was not surfaced: {error}")),
                Err(error) => format!("local SOCKS error after outer failure: {error}"),
            };
            Ok(json!({"down_bytes":downlink.len(),"down_sha256":sha256(&downlink),"receipt_sent":true,"termination":termination}))
        })());
        if application.is_err() {
            cleanup.cancel();
        }
        let peer_result = peer
            .join()
            .map_err(|_| "RST peer panicked".to_owned())
            .and_then(|value| value);
        if peer_result.is_err() {
            cleanup.cancel();
        }
        (application, peer_result)
    });
    if application.is_ok() && peer_result.is_ok() {
        cleanup.disarm();
    }
    let sessions = wait_client_sessions(&client, 1);
    let records = client.control.drain_native_raw_socks_sessions();
    let stopped = client.shutdown();
    target.set_nonblocking(true).map_err(err)?;
    require(
        matches!(target.accept(),Err(error) if error.kind()==io::ErrorKind::WouldBlock),
        "controlled RST peer unexpectedly dialed target",
    )?;
    drop(target);
    drop(TcpListener::bind(target_address).map_err(err)?);
    drop(TcpListener::bind(peer_address).map_err(err)?);
    save(
        &directory.join("traffic-observations.json"),
        &json!({
            "case":"client-rst","application":application.as_ref().ok(),"application_error":application.as_ref().err(),
            "peer":peer_result.as_ref().ok(),"peer_error":peer_result.as_ref().err(),"first_fixture_error":cleanup.first_error.lock().unwrap().clone(),
            "client_records":format!("{records:?}"),"client_report":format!("{stopped:?}"),"all_original_workers_joined":true
        }),
    )?;
    application.as_ref().map_err(Clone::clone)?;
    peer_result.as_ref().map_err(Clone::clone)?;
    sessions?;
    let report = stopped?;
    require(
        report.platform().connects_started() == 1 && report.platform().connects_completed() == 1,
        "outer RST caused another physical connection attempt",
    )?;
    require(
        records.len() == 1,
        "RST case did not return exactly one original session",
    )?;
    let facts = &records[0].report.io;
    let failure = facts
        .first_failure
        .ok_or("outer RST lost its original failure")?;
    require(
        matches!(
            failure.kind,
            VlessRawFailureKind::Io(
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            )
        ) && matches!(failure.raw_os_error, Some(10053 | 10054)),
        "outer RST was mislabeled TLS EOF or clean shutdown",
    )?;
    require(
        failure.phase == VlessRawPhase::Read
            && facts.negotiated_tls_version == Some(0x0304)
            && facts.response_validated_at.is_some()
            && facts.response_header_bytes == 2
            && facts.payload_write_accepted_bytes == (UP.len() + RECEIPT_ACK.len()) as u64
            && facts.payload_read_bytes == DOWN.len() as u64
            && facts.tls_peer_close_notify_at.is_none()
            && facts.transport_dropped_at.is_some(),
        "RST control did not reach the required authenticated data phase",
    )?;
    Ok(
        json!({"application":application?,"peer":peer_result?,"client_record":format!("{:?}",records[0]),
        "original_outer_error":format!("{failure:?}"),"client_report":format!("{report:?}"),
        "peer_original_worker_joined":true,"listeners_rebound":true,"all_owners_stopped":true}),
    )
}

fn payload(mut state: u64) -> Arc<Vec<u8>> {
    Arc::new(
        (0..LARGE_BYTES)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect(),
    )
}

fn fragment_writer(
    mut socket: TcpStream,
    bytes: &[u8],
    stop: &AtomicBool,
) -> Result<Value, String> {
    let mut offset = 0;
    let mut fragments = 0;
    let mut calls = 0;
    let mut partial = 0;
    let deadline = Instant::now() + IO;
    while offset < bytes.len() {
        require(
            !stop.load(Ordering::Acquire),
            "large fixture writer stopped",
        )?;
        let end = (offset + FRAGMENTS[fragments % FRAGMENTS.len()]).min(bytes.len());
        fragments += 1;
        while offset < end {
            require(
                !stop.load(Ordering::Acquire),
                "large fixture writer stopped",
            )?;
            let requested = end - offset;
            let remaining = deadline.saturating_duration_since(Instant::now());
            require(
                !remaining.is_zero(),
                "large fixture writer exceeded its fixed deadline",
            )?;
            socket.set_write_timeout(Some(remaining)).map_err(err)?;
            let written = socket.write(&bytes[offset..end]).map_err(|error| format!("fixture write failed after known prefix {offset}, requested {requested}: {error}"))?;
            require(written != 0, "large fixture write returned zero")?;
            calls += 1;
            partial += usize::from(written < requested);
            offset += written;
        }
    }
    socket.shutdown(Shutdown::Write).map_err(err)?;
    Ok(
        json!({"written":offset,"sha256":sha256(bytes),"fragments":fragments,"write_calls":calls,"partial_writes":partial,"write_shutdown":true}),
    )
}

fn exact_reader(
    mut socket: TcpStream,
    expected: &[u8],
    stop: &AtomicBool,
) -> Result<Value, String> {
    let mut received = Vec::with_capacity(LARGE_BYTES);
    let mut reads = 0;
    let deadline = Instant::now() + IO;
    loop {
        require(
            !stop.load(Ordering::Acquire),
            "large fixture reader stopped",
        )?;
        let mut bytes = vec![0; 32768];
        let remaining = deadline.saturating_duration_since(Instant::now());
        require(
            !remaining.is_zero(),
            "large fixture reader exceeded its fixed deadline",
        )?;
        socket.set_read_timeout(Some(remaining)).map_err(err)?;
        let count = socket.read(&mut bytes).map_err(|error| {
            format!(
                "fixture read failed after {} exact bytes: {error}",
                received.len()
            )
        })?;
        reads += 1;
        if count == 0 {
            break;
        }
        let end = received.len() + count;
        require(
            end <= LARGE_BYTES,
            "large TLS path replayed or exceeded registered application bytes",
        )?;
        if expected.get(received.len()..end) != Some(&bytes[..count]) {
            return Err(format!(
                "large TLS content differs at offset {}, chunk {} bytes, actual SHA256 {}",
                received.len(),
                count,
                sha256(&bytes[..count])
            ));
        }
        received.extend_from_slice(&bytes[..count]);
    }
    require(
        received.len() == LARGE_BYTES,
        "large TLS direction ended before all application bytes",
    )?;
    Ok(json!({"received":received.len(),"sha256":sha256(&received),"reads":reads,"eof":true}))
}

fn peer_join<T>(result: thread::Result<Result<T, String>>) -> Result<T, String> {
    result
        .map_err(|_| "large fixture worker panicked".to_owned())
        .and_then(|value| value)
}

#[allow(
    clippy::too_many_lines,
    reason = "One registered bidirectional case keeps receiver holds, actual Pending admission and original worker joins together"
)]
fn big_duplex(material: &Material, directory: &Path) -> Result<Value, String> {
    let upload = payload(UPLOAD_SEED);
    let download = payload(DOWNLOAD_SEED);
    let (reservation, server_address) = listener()?;
    let (client_reservation, client_address) = listener()?;
    let (target_listener, target_address) = listener()?;
    drop(reservation);
    drop(client_reservation);
    let mut server = CoreOwner::start(&server_config(server_address, material), true)?;
    let mut client = CoreOwner::start(
        &client_config(client_address, server_address, material),
        false,
    )?;
    let mut cleanup = Cleanup::new(vec![client.control.clone(), server.control.clone()]);
    let target_abort = cleanup.worker();
    let target_upload = Arc::clone(&upload);
    let target_download = Arc::clone(&download);
    let (target_started, target_ready) = mpsc::sync_channel(1);
    let (target_release, target_read_allowed) = mpsc::sync_channel(1);
    let (application_release, application_read_allowed) = mpsc::sync_channel(1);
    let (driver_result, target_result) = thread::scope(|scope| {
        let target = scope.spawn(move || target_abort.track((|| {
            let socket = accept_stoppable(&target_listener, &target_abort.stop)?;
            socket2::SockRef::from(&socket).set_recv_buffer_size(RECEIVE_BUFFER).map_err(err)?;
            own_fixture_socket(&target_abort, &socket)?;
            let writer_socket = socket.try_clone().map_err(err)?;
            let receiver_buffer = socket2::SockRef::from(&socket).recv_buffer_size().map_err(err)?;
            thread::scope(|target_scope| {
                let writer = target_scope.spawn(|| {
                    target_abort.track((|| {
                        target_started.send(()).map_err(err)?;
                        fragment_writer(writer_socket, &target_download, &target_abort.stop)
                    })())
                });
                let read = target_abort.track(target_read_allowed.recv_timeout(IO).map_err(err).and_then(|()| exact_reader(socket, &target_upload, &target_abort.stop)));
                let write = peer_join(writer.join());
                Ok::<_,String>(json!({"read":read?,"write":write?,"receiver_buffer":receiver_buffer,"writer_joined":true}))
            })
        })()));
        let driver_result = (|| {
            let application = socks(client.address, target_address, false, &[])?;
            socket2::SockRef::from(&application)
                .set_recv_buffer_size(RECEIVE_BUFFER)
                .map_err(err)?;
            own_fixture_socket(&cleanup.worker(), &application)?;
            let receiver_buffer = socket2::SockRef::from(&application)
                .recv_buffer_size()
                .map_err(err)?;
            let writer_socket = application.try_clone().map_err(err)?;
            let app_abort = cleanup.worker();
            let read_abort = cleanup.worker();
            let app_upload = Arc::clone(&upload);
            let app_download = Arc::clone(&download);
            let (writer_started, writer_ready) = mpsc::sync_channel(1);
            let writer = scope.spawn(move || {
                app_abort.track((|| {
                    writer_started.send(()).map_err(err)?;
                    fragment_writer(writer_socket, &app_upload, &app_abort.stop)
                })())
            });
            let reader = scope.spawn(move || {
                read_abort.track((|| {
                    application_read_allowed.recv_timeout(IO).map_err(err)?;
                    exact_reader(application, &app_download, &read_abort.stop)
                })())
            });
            let holds = (|| {
                target_ready.recv_timeout(IO).map_err(err)?;
                writer_ready.recv_timeout(IO).map_err(err)?;
                let began = Instant::now();
                loop {
                    if cleanup.stop.load(Ordering::Acquire) {
                        break Err("fixture worker failed before receiver release".to_owned());
                    }
                    let snapshot = client
                        .control
                        .native_raw_socks_snapshot()
                        .ok_or("missing live Native snapshot")?;
                    if began.elapsed() >= HOLD_MIN
                        && snapshot.raw_writes_pending_peak > 0
                        && snapshot.raw_reads_pending_peak > 0
                    {
                        break Ok::<_, String>(
                            json!({"hold_ms":began.elapsed().as_millis(),"raw_writes_pending_peak":snapshot.raw_writes_pending_peak,
                            "raw_reads_pending_peak":snapshot.raw_reads_pending_peak,"snapshot":format!("{snapshot:?}")}),
                        );
                    }
                    if began.elapsed() >= HOLD_MAX {
                        break Err(format!(
                            "actual Native read/write Pending was not observed while both receivers held: {snapshot:?}"
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            })();
            let holds = cleanup.worker().track(holds);
            let release_target = target_release.send(()).map_err(err);
            let release_app = application_release.send(()).map_err(err);
            if release_target.is_err() || release_app.is_err() {
                cleanup.cancel();
            }
            let written = peer_join(writer.join());
            let received = peer_join(reader.join());
            release_target?;
            release_app?;
            Ok::<_, String>(
                json!({"hold":holds?,"written":written?,"received":received?,"receiver_buffer":receiver_buffer,"writer_joined":true,"reader_joined":true}),
            )
        })();
        let driver_result = cleanup.worker().track(driver_result);
        if driver_result.is_err() {
            let _released = target_release.try_send(());
            let _released = application_release.try_send(());
        }
        let target_result = peer_join(target.join());
        if target_result.is_err() {
            cleanup.cancel();
        }
        (driver_result, target_result)
    });
    if driver_result.is_ok() && target_result.is_ok() {
        cleanup.disarm();
    }
    let sessions = wait_client_sessions(&client, 1);
    let records = client.control.drain_native_raw_socks_sessions();
    let client_report = client.shutdown();
    let server_report = server.shutdown();
    drop(TcpListener::bind(target_address).map_err(err)?);
    save(
        &directory.join("traffic-observations.json"),
        &json!({
            "case":"big-duplex","application":driver_result.as_ref().ok(),"application_error":driver_result.as_ref().err(),
            "independent_target":target_result.as_ref().ok(),"target_error":target_result.as_ref().err(),
            "first_fixture_error":cleanup.first_error.lock().unwrap().clone(),"client_records":format!("{records:?}"),
            "client_report":format!("{client_report:?}"),"server_report":format!("{server_report:?}"),"all_original_workers_joined":true
        }),
    )?;
    driver_result.as_ref().map_err(Clone::clone)?;
    target_result.as_ref().map_err(Clone::clone)?;
    sessions?;
    let client_report = client_report?;
    let server_report = server_report?;
    validate_client_records(&records, 1)?;
    let facts = &records[0].report.io;
    let native = client_report
        .native_raw_socks()
        .ok_or("missing Native Core terminal report")?;
    let Some(VlessServerCoreReport::Tls(tls)) = server_report.native_vless_server() else {
        return Err("missing Core TLS server report".to_owned());
    };
    require(
        facts.payload_write_accepted_bytes == LARGE_BYTES as u64
            && facts.payload_read_bytes == LARGE_BYTES as u64
            && facts.request_header_accepted_bytes == 26
            && facts.response_header_bytes == 2
            && facts.tls_peer_close_notify_at.is_some()
            && facts.write_shutdown_at.is_some()
            && native.snapshot.raw_writes_pending_peak > 0
            && native.snapshot.raw_reads_pending_peak > 0,
        "large Native TLS bytes/Pending/directional terminal observations differ",
    )?;
    require(
        tls.tls13_handshakes() == 1
            && tls.vless_responses_flushed() == 1
            && tls.service().sessions_completed() == 1
            && tls.service().relay_failures() == 0
            && tls.application_bytes_read() == LARGE_BYTES as u64
            && tls.application_bytes_accepted() == LARGE_BYTES as u64
            && tls.close_notify_received() == 1
            && tls.close_notify_sent() == 1,
        "large Core TLS server phase/data/EOF observations differ",
    )?;
    Ok(
        json!({"application":driver_result?,"independent_target":target_result?,"bytes_each_direction":LARGE_BYTES,
        "up_sha256":sha256(&upload),"down_sha256":sha256(&download),"client_record":format!("{:?}",records[0]),
        "client_report":format!("{client_report:?}"),"server_report":format!("{server_report:?}"),
        "target_original_worker_joined":true,"listeners_rebound":true,"all_owners_stopped":true}),
    )
}
