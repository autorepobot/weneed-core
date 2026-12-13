// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only hypothesis change: remove the qualified observation config's record fragment cap.
mod wire;
use crate::fixture::{IO, err};
use crate::inner::TlsConfigs;
use rustls::{ServerConfig, ServerConnection};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wire::Wire;

const CAPACITY: usize = 9;
const MAX_CONNECTIONS: usize = 64;
const POLL: Duration = Duration::from_millis(100);
const JOIN: Duration = Duration::from_secs(20);

#[derive(Default)]
struct State {
    opened: usize,
    active: usize,
    peak: usize,
    failed: usize,
    joined: usize,
    flights: usize,
    wire_read: usize,
    wire_written: usize,
    sockets: BTreeMap<usize, TcpStream>,
    first_records: Vec<Value>,
    terminals: Vec<Value>,
    errors: Vec<String>,
}
#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    state: Mutex<State>,
}
impl Shared {
    fn snapshot(&self) -> Value {
        let s = self.state.lock().unwrap();
        json!({"opened":s.opened,"active":s.active,"active_peak":s.peak,"failed":s.failed,
            "workers_joined":s.joined,"observation_flights":s.flights,
            "wire":{"read":s.wire_read,"written":s.wire_written,"closed":s.terminals.len()},
            "exchanges":0,"read_bytes":0,"written_bytes":0,"completed":0,"expected_faults":0,
            "download_ends":0,"frame_bytes":16384,"first_records":s.first_records,"errors":s.errors})
    }
    fn cancel(&self) {
        self.stop.store(true, Ordering::SeqCst);
        for socket in self.state.lock().unwrap().sockets.values() {
            // Cancellation wakes bounded read/write; terminal errors remain classified below.
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, String> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("missing string {name}"))
}
fn event(name: &str, sequence: usize, mut data: Value) -> Result<(), String> {
    data["pid"] = json!(std::process::id());
    data["sequence"] = json!(sequence);
    let mut output = io::stdout().lock();
    writeln!(
        output,
        "{}",
        json!({"event":name,"role":"observation","data":data})
    )
    .map_err(err)?;
    output.flush().map_err(err)
}
fn commands(mut handle: impl FnMut(&str, usize) -> Result<bool, String>) -> Result<(), String> {
    let mut input = io::stdin().lock();
    let mut previous = 0;
    loop {
        let mut line = Vec::new();
        let count = Read::by_ref(&mut input)
            .take(16 * 1024 + 1)
            .read_until(b'\n', &mut line)
            .map_err(err)?;
        if count == 0 || line.len() > 16 * 1024 {
            return Err("control input closed or exceeds16KiB".into());
        }
        let value: Value = serde_json::from_slice(&line).map_err(err)?;
        let sequence = value["sequence"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or("invalid command sequence")?;
        if sequence <= previous {
            return Err("command sequence must increase".into());
        }
        previous = sequence;
        if handle(field(&value, "command")?, sequence)? {
            return Ok(());
        }
    }
}
fn polling(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}
fn peer_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
    )
}
fn cancelled_io(error: &io::Error, shared: &Shared) -> bool {
    shared.stop.load(Ordering::SeqCst)
        && matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
        )
}
fn closed(
    conn: &ServerConnection,
    wire: &Wire,
    flight: bool,
    kind: &str,
) -> Result<&'static str, String> {
    if !wire.has_read() {
        return Ok("empty_peer_close");
    }
    if !flight {
        return Err(format!("{kind} before complete genuine TLS flight"));
    }
    if conn.is_handshaking() {
        return Ok(if kind == "tcp_eof" {
            "reality_takeover_peer_eof"
        } else {
            "reality_takeover_peer_reset"
        });
    }
    Ok(if kind == "tcp_eof" {
        "probe_completed_peer_eof"
    } else {
        "probe_completed_peer_reset"
    })
}
fn certificate_probe_alert(error: &rustls::Error, flight: bool, handshaking: bool) -> bool {
    // Go's six startup WebPKI probes do not trust this test-only CA. Accept only
    // their exact certificate rejection after the full genuine initial flight.
    // This is not evidence that a REALITY application client authenticated.
    flight
        && handshaking
        && matches!(
            error,
            rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate)
        )
}
fn duplicate_ccs_probe_error(
    error: &rustls::Error,
    flight: bool,
    handshaking: bool,
    verified_ccs: usize,
) -> bool {
    flight
        && handshaking
        && verified_ccs >= 2
        && matches!(
            error,
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::IllegalMiddleboxChangeCipherSpec)
        )
}

struct WorkerGuard {
    id: usize,
    shared: Arc<Shared>,
}
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        state.sockets.remove(&self.id);
        state.active -= 1;
    }
}

fn flush_tls(
    conn: &mut ServerConnection,
    wire: &mut Wire,
    shared: &Shared,
    deadline: Instant,
) -> Result<(), String> {
    while conn.wants_write() {
        if shared.stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("TLS flight write exceeds15s session deadline".into());
        }
        match conn.write_tls(wire) {
            Ok(0) => return Err("TLS write made no progress".into()),
            Ok(_) => {}
            Err(error) if polling(&error) => {}
            Err(error) if cancelled_io(&error, shared) => return Ok(()),
            Err(error) => return Err(format!("TLS flight write: {error}")),
        }
    }
    wire.flush().map_err(err)
}
fn publish_flight(id: usize, wire: &Wire, shared: &Shared, output: &Path) -> Result<(), String> {
    let mut record = wire.first_record()?;
    record["id"] = json!(id);
    record["local"] = json!(wire.socket.local_addr().map_err(err)?);
    record["peer"] = json!(wire.socket.peer_addr().map_err(err)?);
    // Fresh output is required; first-record receipts are never overwritten.
    let path = output.join(format!("first-record-{id:03}.json"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(err)?;
    file.write_all(&serde_json::to_vec_pretty(&record).map_err(err)?)
        .map_err(err)?;
    let parse_error = record["server_hello_parse_error"]
        .as_str()
        .map(str::to_owned);
    record.as_object_mut().unwrap().remove("bytes_hex");
    let mut state = shared.state.lock().unwrap();
    state.flights += 1;
    state.first_records.push(record);
    if let Some(error) = parse_error {
        return Err(error);
    }
    Ok(())
}

fn session(
    id: usize,
    conn: &mut ServerConnection,
    wire: &mut Wire,
    shared: &Shared,
    output: &Path,
) -> Result<&'static str, String> {
    let deadline = Instant::now() + IO;
    let mut flight = false;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return Ok("supervisor_cancelled");
        }
        if Instant::now() >= deadline {
            return Err("observation session exceeds15s deadline".into());
        }
        flush_tls(conn, wire, shared, deadline)?;
        if shared.stop.load(Ordering::SeqCst) {
            return Ok("supervisor_cancelled");
        }
        if !flight && conn.is_handshaking() && conn.wants_read() && wire.first_complete() {
            publish_flight(id, wire, shared, output)?;
            flight = true;
        }
        match conn.read_tls(wire) {
            Ok(0) if shared.stop.load(Ordering::SeqCst) => return Ok("supervisor_cancelled"),
            Ok(0) => return closed(conn, wire, flight, "tcp_eof"),
            Ok(_) => {}
            Err(error) if polling(&error) => continue,
            Err(error) if cancelled_io(&error, shared) => return Ok("supervisor_cancelled"),
            Err(error) if peer_closed(&error) => return closed(conn, wire, flight, "tcp_reset"),
            Err(error) => return Err(format!("observation target read: {error}")),
        }
        // Other alerts and protocol errors remain failures even after a valid flight.
        match conn.process_new_packets() {
            Ok(_) => {}
            Err(error) if certificate_probe_alert(&error, flight, conn.is_handshaking()) => {
                return Ok("probe_certificate_rejected_bad_certificate");
            }
            Err(error)
                if duplicate_ccs_probe_error(
                    &error,
                    flight,
                    conn.is_handshaking(),
                    wire.verified_ccs_count(),
                ) =>
            {
                return Ok("probe_duplicate_ccs_rejected");
            }
            Err(error) => return Err(format!("observation TLS protocol: {error}")),
        }
        let mut discard = [0; 16 * 1024];
        loop {
            match conn.reader().read(&mut discard) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(format!("observation plaintext read: {error}")),
            }
        }
    }
}

fn worker(
    id: usize,
    socket: TcpStream,
    config: Arc<ServerConfig>,
    shared: Arc<Shared>,
    output: &Path,
) -> Result<(), String> {
    let guard = WorkerGuard { id, shared };
    let mut wire = Wire::new(socket, Arc::clone(&guard.shared));
    let mut conn = ServerConnection::new(config).map_err(err)?;
    let result = session(id, &mut conn, &mut wire, &guard.shared, output);
    let mut receipt = wire.receipt()?;
    receipt["id"] = json!(id);
    receipt["tls_handshake_completed"] = json!(!conn.is_handshaking());
    receipt["classification"] = json!(
        result
            .as_ref()
            .copied()
            .unwrap_or("unexpected_target_error")
    );
    receipt["tls_peer_alert"] = if result
        .as_ref()
        .is_ok_and(|kind| *kind == "probe_certificate_rejected_bad_certificate")
    {
        json!({"name":"BadCertificate","code":42,"original_error":"AlertReceived(BadCertificate)"})
    } else {
        Value::Null
    };
    receipt["tls_peer_rejection"] = if result
        .as_ref()
        .is_ok_and(|kind| *kind == "probe_duplicate_ccs_rejected")
    {
        let original =
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::IllegalMiddleboxChangeCipherSpec);
        json!({"name":"IllegalMiddleboxChangeCipherSpec","original_error":original.to_string(),
            "original_debug":format!("{original:?}"),"required_exact_ccs_records":2,
            "classification_scope":"deliberate startup probe rejection; not business authentication"})
    } else {
        Value::Null
    };
    receipt["error"] = json!(result.as_ref().err());
    let mut state = guard.shared.state.lock().unwrap();
    state.terminals.push(receipt);
    result.map(|_| ())
}
fn reap(workers: &mut Vec<JoinHandle<Result<(), String>>>, shared: &Shared, all: bool) {
    let mut index = 0;
    while index < workers.len() {
        if all || workers[index].is_finished() {
            let result = workers.swap_remove(index).join();
            let failure = match result {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error),
                Err(_) => Some("observation worker panic".into()),
            };
            let mut state = shared.state.lock().unwrap();
            state.joined += 1;
            if let Some(error) = failure {
                state.failed += 1;
                state.errors.push(error);
            }
        } else {
            index += 1;
        }
    }
}
fn accept_loop(
    listener: &TcpListener,
    config: &Arc<ServerConfig>,
    shared: &Arc<Shared>,
    output: &Path,
) -> Result<(), String> {
    let mut workers = Vec::new();
    let result = (|| {
        while !shared.stop.load(Ordering::SeqCst) {
            reap(&mut workers, shared, false);
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).map_err(err)?;
                    socket.set_read_timeout(Some(POLL)).map_err(err)?;
                    socket.set_write_timeout(Some(POLL)).map_err(err)?;
                    let retained = socket.try_clone().map_err(err)?;
                    let id = {
                        let mut state = shared.state.lock().unwrap();
                        if state.active >= CAPACITY || state.opened >= MAX_CONNECTIONS {
                            return Err("observation connection capacity exceeded".into());
                        }
                        state.opened += 1;
                        state.active += 1;
                        state.peak = state.peak.max(state.active);
                        let id = state.opened;
                        state.sockets.insert(id, retained);
                        id
                    };
                    let (tls, owned, output) =
                        (Arc::clone(config), Arc::clone(shared), output.to_path_buf());
                    workers.push(thread::spawn(move || {
                        worker(id, socket, tls, owned, &output)
                    }));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(err(error)),
            }
        }
        Ok(())
    })();
    shared.cancel();
    reap(&mut workers, shared, true);
    result
}

struct Owner {
    address: SocketAddr,
    shared: Arc<Shared>,
    task: Option<JoinHandle<Result<(), String>>>,
}
impl Owner {
    fn stop(&mut self) -> Result<(), String> {
        self.shared.cancel();
        if let Some(task) = self.task.take() {
            let deadline = Instant::now() + JOIN;
            while !task.is_finished() {
                if Instant::now() >= deadline {
                    return Err("observation shutdown/join exceeds20s".into());
                }
                thread::sleep(Duration::from_millis(5));
            }
            task.join()
                .map_err(|_| "observation accept owner panic".to_owned())??;
        }
        let listener = TcpListener::bind(self.address).map_err(err)?;
        drop(listener);
        Ok(())
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn finish(owner: &mut Owner, output: &Path, sequence: usize) -> Result<(), String> {
    owner.stop()?;
    let state = owner.shared.state.lock().unwrap();
    let clean = state.active == 0 && state.sockets.is_empty() && state.joined == state.opened;
    let failed = state.failed;
    let records = state.terminals.clone();
    drop(state);
    let mut data = json!({"snapshot":owner.shared.snapshot(),"snapshot2":null,"all_workers_joined":clean,
        "listener_rebound":true,"wire_traces":records,"wire_traces2":null});
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output.join("final.json"))
        .map_err(err)?;
    file.write_all(&serde_json::to_vec_pretty(&data).map_err(err)?)
        .map_err(err)?;
    data.as_object_mut().unwrap().remove("wire_traces");
    data.as_object_mut().unwrap().remove("wire_traces2");
    event("STOPPED", sequence, data)?;
    if !clean || failed != 0 {
        return Err("observation ended with worker/resource failures".into());
    }
    Ok(())
}

pub(super) fn run() -> Result<(), String> {
    let path =
        PathBuf::from(std::env::var_os("WENEED_E2_ROLE_CONFIG").ok_or("role config path required")?);
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(err)?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("role config exceeds2MiB".into());
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(err)?;
    if field(&value, "role")? != "observation" || value["concurrency"].as_u64() != Some(1) {
        return Err("observation role requires concurrency1".into());
    }
    let address: SocketAddr = field(&value, "observation")?.parse().map_err(err)?;
    if !address.is_ipv4() || !address.ip().is_loopback() {
        return Err("observation address must be IPv4 loopback".into());
    }
    let output = PathBuf::from(field(&value, "output")?);
    fs::create_dir_all(&output).map_err(err)?;
    if fs::read_dir(&output).map_err(err)?.next().is_some() {
        return Err("observation output must be empty".into());
    }
    let qualified = TlsConfigs::load(Path::new(field(&value, "material")?), true)?.server;
    let mut config = (*qualified).clone();
    config.max_fragment_size = None;
    let config = Arc::new(config);
    let listener = TcpListener::bind(address).map_err(err)?;
    listener.set_nonblocking(true).map_err(err)?;
    let address = listener.local_addr().map_err(err)?;
    let shared = Arc::new(Shared::default());
    let (worker_shared, owned_output) = (Arc::clone(&shared), output.clone());
    let task =
        thread::spawn(move || accept_loop(&listener, &config, &worker_shared, &owned_output));
    let mut owner = Owner {
        address,
        shared,
        task: Some(task),
    };
    event(
        "READY",
        0,
        json!({"address":address,"address2":null,"capacity":CAPACITY,"max_connections":MAX_CONNECTIONS,
        "max_fragment_size":null,"alpn_protocols":[],"send_tls13_tickets":0,"session_deadline_ms":15000,"shutdown_bound_ms":20000}),
    )?;
    commands(|command, sequence| {
        match command {
            "SNAPSHOT" => event(
                "SNAPSHOT",
                sequence,
                json!({"snapshot":owner.shared.snapshot(),"snapshot2":null}),
            )?,
            "EXIT" => {
                finish(&mut owner, &output, sequence)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported observation command {command}")),
        }
        Ok(false)
    })
}

#[cfg(test)]
mod tests {
    use super::{certificate_probe_alert, duplicate_ccs_probe_error};
    #[test]
    fn duplicate_ccs_probe_requires_exact_error_complete_flight_and_wire_witness() {
        let deliberate =
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::IllegalMiddleboxChangeCipherSpec);
        assert!(duplicate_ccs_probe_error(&deliberate, true, true, 2));
        assert!(duplicate_ccs_probe_error(&deliberate, true, true, 16));
        assert!(!duplicate_ccs_probe_error(&deliberate, false, true, 2));
        assert!(!duplicate_ccs_probe_error(&deliberate, true, false, 2));
        assert!(!duplicate_ccs_probe_error(&deliberate, true, true, 1));
        assert!(!duplicate_ccs_probe_error(
            &rustls::Error::General("other target protocol error".into()),
            true,
            true,
            2
        ));
        assert!(!duplicate_ccs_probe_error(
            &rustls::Error::AlertReceived(rustls::AlertDescription::DecryptError),
            true,
            true,
            2
        ));
    }
    #[test]
    fn probe_rejection_does_not_hide_other_alerts_or_preflight_errors() {
        let rejected = rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate);
        assert!(certificate_probe_alert(&rejected, true, true));
        assert!(!certificate_probe_alert(&rejected, false, true));
        assert!(!certificate_probe_alert(&rejected, true, false));
        let unexpected = rustls::Error::AlertReceived(rustls::AlertDescription::DecryptError);
        assert!(!certificate_probe_alert(&unexpected, true, true));
        assert!(!certificate_probe_alert(
            &rustls::Error::General("unexpected target protocol".into()),
            true,
            true
        ));
    }
}
