// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Four separately sampled process roles. Control remains responsive while
//! bounded generator workers continuously exercise the original Core pair.
use super::fixture::{self, CoreOwner, IO, bound, err, save};
use super::runtime_api::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const FRAME: usize = 16 * 1024;
const PAYLOAD: u8 = 0x5a;
const PEER_ABORT: u8 = 0xa5;
const DOWNLOAD_END: u8 = 0xc3;
const MAX_CONNECTIONS: usize = 1000;
const POLL: Duration = Duration::from_millis(100);

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("missing string {key}"))
}
fn number(value: &Value, key: &str) -> Result<usize, String> {
    value[key]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| format!("invalid integer {key}"))
}
fn address(value: &Value, key: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = field(value, key)?.parse().map_err(err)?;
    if !address.is_ipv4() || !address.ip().is_loopback() {
        return Err("role addresses must be IPv4 loopback".to_owned());
    }
    Ok(address)
}
fn event(role: &str, name: &str, sequence: usize, mut data: Value) -> Result<(), String> {
    data["sequence"] = json!(sequence);
    data["pid"] = json!(std::process::id());
    let line =
        serde_json::to_string(&json!({"event":name,"role":role,"data":data})).map_err(err)?;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{line}").map_err(err)?;
    output.flush().map_err(err)
}
fn commands(
    mut handle: impl FnMut(&str, usize, &Value) -> Result<bool, String>,
) -> Result<(), String> {
    let mut input = std::io::stdin().lock();
    let mut previous = 0;
    loop {
        let mut line = Vec::new();
        let read = Read::by_ref(&mut input)
            .take(16 * 1024 + 1)
            .read_until(b'\n', &mut line)
            .map_err(err)?;
        if read == 0 {
            return Err("control stdin closed before EXIT".to_owned());
        }
        if line.len() > 16 * 1024 {
            return Err("control command exceeds bound".to_owned());
        }
        let value: Value = serde_json::from_slice(&line).map_err(err)?;
        let sequence = number(&value, "sequence")?;
        if sequence <= previous {
            return Err("command sequences must increase per role".to_owned());
        }
        previous = sequence;
        if handle(field(&value, "command")?, sequence, &value)? {
            return Ok(());
        }
    }
}

#[derive(Default)]
struct Metrics {
    opened: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    exchanges: AtomicUsize,
    read_bytes: AtomicUsize,
    written_bytes: AtomicUsize,
    completed: AtomicUsize,
    expected_faults: AtomicUsize,
    download_ends: AtomicUsize,
    failed: AtomicUsize,
    workers_joined: AtomicUsize,
}
impl Metrics {
    fn opened(&self) -> Result<(), String> {
        if self.opened.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            return Err("new connection budget exceeds1000".to_owned());
        }
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        Ok(())
    }
    fn snapshot(&self) -> Value {
        let get = |value: &AtomicUsize| value.load(Ordering::SeqCst);
        json!({"opened":get(&self.opened),"active":get(&self.active),"active_peak":get(&self.peak),"exchanges":get(&self.exchanges),"read_bytes":get(&self.read_bytes),"written_bytes":get(&self.written_bytes),"completed":get(&self.completed),"expected_faults":get(&self.expected_faults),"download_ends":get(&self.download_ends),"failed":get(&self.failed),"workers_joined":get(&self.workers_joined),"frame_bytes":FRAME})
    }
}

#[derive(Default)]
struct RecordTotals {
    drained: usize,
    tls13: usize,
    completed: usize,
    cancelled: usize,
    failed: usize,
    up: u64,
    down: u64,
    non_success: Vec<Value>,
    overflow: bool,
}
impl RecordTotals {
    fn drain(&mut self, owner: &CoreOwner) {
        for record in owner.control.drain_native_raw_socks_sessions() {
            self.drained += 1;
            self.tls13 += usize::from(record.report.io.negotiated_tls_version == Some(0x0304));
            self.up += record.report.io.payload_write_accepted_bytes;
            self.down += record.report.io.payload_read_bytes;
            match record.report.result {
                Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => self.completed += 1,
                Ok(AsyncRawSocksSessionTermination::Cancelled) => self.cancelled += 1,
                _ => self.failed += 1,
            }
            if record.report.result != Ok(AsyncRawSocksSessionTermination::DirectionsClosed) {
                if self.non_success.len() < 32 {
                    self.non_success.push(non_success_record(&record));
                } else {
                    self.overflow = true;
                }
            }
        }
    }
    fn check_bound(&self) -> Result<(), String> {
        if self.overflow {
            Err("non-success session evidence exceeded32 rows; qualification invalid".to_owned())
        } else {
            Ok(())
        }
    }
    fn value(&self) -> Value {
        json!({"drained":self.drained,"tls13":self.tls13,"completed":self.completed,"cancelled":self.cancelled,"failed":self.failed,"up_bytes":self.up,"down_bytes":self.down,"non_success":self.non_success,"overflow":self.overflow,"non_success_limit":32})
    }
}
fn non_success_record(record: &CoreNativeRawSocksSessionRecord) -> Value {
    let (class, phase, kind, raw_os_error) = match record.report.result {
        Err(RawSessionFailure::Transport(failure)) => (
            "transport",
            Some(format!("{:?}", failure.phase)),
            Some(format!("{:?}", failure.kind)),
            failure.raw_os_error,
        ),
        Err(RawSessionFailure::Frontend(failure)) => {
            ("frontend", None, Some(format!("{failure:?}")), None)
        }
        Ok(AsyncRawSocksSessionTermination::Cancelled) => ("cancelled", None, None, None),
        Ok(AsyncRawSocksSessionTermination::Blocked) => ("blocked", None, None, None),
        Ok(AsyncRawSocksSessionTermination::AddressRejected) => {
            ("address_rejected", None, None, None)
        }
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => {
            ("directions_closed", None, None, None)
        }
    };
    let io = &record.report.io;
    let first_failure = io.first_failure.map(|failure| json!({
        "phase":format!("{:?}",failure.phase),"kind":format!("{:?}",failure.kind),"raw_os_error":failure.raw_os_error
    }));
    json!({
        "id":record.id,"peer_addr":record.peer_addr,"class":class,"phase":phase,"kind":kind,"raw_os_error":raw_os_error,
        "first_failure":first_failure,"close_error":record.report.close_error.map(|error|format!("{error:?}")),
        "tls_version":io.negotiated_tls_version,"tls_authenticated":io.authenticated_at.is_some(),
        "tls_handshake_completed":io.tls_handshake_completed_at.is_some(),
        "request_submitted":io.request_submitted_at.is_some(),"response_validated":io.response_validated_at.is_some(),
        "request_after_authentication":matches!((io.authenticated_at,io.request_submitted_at),(Some(auth),Some(request)) if request>=auth),
        "request_header_accepted_bytes":io.request_header_accepted_bytes,"request_header_uncertain_bytes":io.request_header_uncertain_bytes,
        "response_header_bytes":io.response_header_bytes,"payload_write_accepted_bytes":io.payload_write_accepted_bytes,
        "payload_write_uncertain_bytes":io.payload_write_uncertain_bytes,"payload_read_bytes":io.payload_read_bytes,
        "tls_peer_close_notify":io.tls_peer_close_notify_at.is_some(),"write_shutdown":io.write_shutdown_at.is_some()
    })
}
fn core_snapshot(owner: &CoreOwner, records: &mut RecordTotals, role: &str) -> Value {
    records.drain(owner);
    let raw=owner.control.native_raw_socks_snapshot().map(|s|json!({"active":s.active,"active_peak":s.active_peak,"active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"handshakes":s.handshakes,"tls_handshakes":s.tls_handshakes,"tls_handshakes_peak":s.tls_handshakes_peak,"raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"tasks_started":s.tasks_started,"tasks_joined":s.tasks_joined,"frontend_tasks":s.frontend_tasks,"worker_threads":s.worker_threads,"records_dropped":s.records_dropped,"registry_entries":s.registry_entries,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,"raw_reads_pending_peak":s.raw_reads_pending_peak,"raw_writes_pending_peak":s.raw_writes_pending_peak,"raw_shutdowns_pending_peak":s.raw_shutdowns_pending_peak,"task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"session_errors":s.session_errors,"close_errors":s.close_errors}));
    let server=if role=="server"{owner.control.native_vless_server_snapshot().map(|s|json!({"active":s.active,"active_peak":s.active_peak,"active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"handshakes":s.handshakes,"handshake_peak":s.handshake_peak,"accepted":s.accepted,"tasks_started":s.tasks_started,"tasks_joined":s.tasks_joined,"frontend_tasks":s.session_tasks,"worker_threads":s.worker_threads,"raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,"raw_reads_pending_peak":s.raw_reads_pending_peak,"raw_writes_pending_peak":s.raw_writes_pending_peak,"raw_shutdowns_pending_peak":s.raw_shutdowns_pending_peak,"reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,"target_reads_pending":s.target_reads_pending,"target_reads_pending_peak":s.target_reads_pending_peak,"target_writes_pending":s.target_writes_pending,"target_writes_pending_peak":s.target_writes_pending_peak,"task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"accept_failures":s.accept_failures,"handshake_failures":s.handshake_failures,"handshakes_cancelled":s.handshakes_cancelled,"dispatch_failures":s.dispatch_failures,"sessions_started":s.sessions_started,"sessions_completed":s.sessions_completed,"sessions_cancelled":s.sessions_cancelled,"sessions_blocked":s.sessions_blocked,"relay_failures":s.relay_failures,"worker_panics":s.worker_panics,"tls13_handshakes":s.tls13_handshakes,"tls_handshakes_completed":s.tls_handshakes_completed,"close_notify_received":s.close_notify_received,"close_notify_sent":s.close_notify_sent,"read_poll_waits":s.read_poll_waits,"write_poll_waits":s.write_poll_waits,"bridge_queued":s.bridge_queued,"bridge_active":s.bridge_active,"bridge_queue_peak":s.bridge_queue_peak,"bridge_worker_alive":s.bridge_worker_alive}))}else{None};
    let snapshot=if role=="server"{server.clone().unwrap_or(Value::Null)}else{raw.unwrap_or(Value::Null)};
    let available=role=="server" && server.is_some();
    json!({"snapshot":snapshot,"records":records.value(),"lifecycle":format!("{:?}",owner.control.status()),"live_server_counters_available":available})
}
fn core_role(config: &Value, role: &str, output: &Path) -> Result<(), String> {
    let mut owner = CoreOwner::start(&config["core_config"], role == "server")?;
    let mut records = RecordTotals::default();
    event(
        role,
        "READY",
        0,
        json!({"address":owner.address,"capacity":2048,"frame_bytes":FRAME}),
    )?;
    commands(|command, sequence, value| {
        match command {
            "SNAPSHOT" => {
                event(
                    role,
                    "SNAPSHOT",
                    sequence,
                    core_snapshot(&owner, &mut records, role),
                )?;
                records.check_bound()?;
            }
            "CANCEL" if role == "client" => {
                let id = number(value, "id")?;
                let delivered = owner.control.cancel_native_raw_session(id);
                event(
                    role,
                    "CANCELLED",
                    sequence,
                    json!({"id":id,"delivered":delivered}),
                )?;
            }
            "EXIT" => {
                let report = owner.shutdown()?;
                records.drain(&owner);
                let tls = match report.native_vless_server() {
                    Some(VlessServerCoreReport::Tls(tls)) => Some(
                        json!({"tls13_handshakes":tls.tls13_handshakes(),"tls_handshake_failures":tls.tls_handshake_failures(),"vless_responses_flushed":tls.vless_responses_flushed(),"close_notify_received":tls.close_notify_received(),"close_notify_sent":tls.close_notify_sent(),"application_bytes_read":tls.application_bytes_read(),"application_bytes_accepted":tls.application_bytes_accepted(),"sessions_completed":tls.service().sessions_completed(),"sessions_cancelled":tls.service().sessions_cancelled(),"relay_failures":tls.service().relay_failures(),"worker_panics":tls.service().worker_panics(),"peak_active_connections":tls.service().peak_active_connections(),"peak_pending_handshakes":tls.service().peak_pending_handshakes()}),
                    ),
                    _ => None,
                };
                let data = json!({"cleanup_clean":report.cleanup_failures().is_empty(),"listener_rebound":true,"records":records.value(),"tls":tls,"snapshot":core_snapshot(&owner,&mut records,role)["snapshot"],"report":format!("{report:?}")});
                save(&output.join("final.json"), &data)?;
                records.check_bound()?;
                event(role, "STOPPED", sequence, data)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported {role} command {command}")),
        }
        Ok(false)
    })
}

struct TargetOwner {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
    task: Option<JoinHandle<Result<(), String>>>,
}
impl TargetOwner {
    fn start(address: SocketAddr, capacity: usize) -> Result<Self, String> {
        let listener = TcpListener::bind(address).map_err(err)?;
        listener.set_nonblocking(true).map_err(err)?;
        let address = listener.local_addr().map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(Metrics::default());
        let (owned_stop, owned_metrics) = (Arc::clone(&stop), Arc::clone(&metrics));
        let task = thread::Builder::new()
            .name("tls-resource-target-owner".into())
            .spawn(move || {
                let result = target_accept(listener, capacity, &owned_stop, &owned_metrics);
                if let Err(error) = &result {
                    let _ = event("target", "ERROR", 0, json!({"detail":error}));
                }
                result
            })
            .map_err(err)?;
        Ok(Self {
            address,
            stop,
            metrics,
            task: Some(task),
        })
    }
    fn shutdown(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.join().map_err(|_| "target owner panic".to_owned())??;
        }
        drop(TcpListener::bind(self.address).map_err(err)?);
        Ok(())
    }
}
impl Drop for TargetOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
fn target_accept(
    listener: TcpListener,
    capacity: usize,
    stop: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
) -> Result<(), String> {
    let mut workers: Vec<JoinHandle<Result<(), String>>> = Vec::new();
    let mut failure = None;
    while !stop.load(Ordering::SeqCst) {
        let mut index = 0;
        while index < workers.len() {
            if workers[index].is_finished() {
                let worker = workers.swap_remove(index);
                match worker.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        failure.get_or_insert(error);
                        stop.store(true, Ordering::SeqCst);
                    }
                    Err(_) => {
                        failure.get_or_insert("target worker panic".to_owned());
                        stop.store(true, Ordering::SeqCst);
                    }
                }
                metrics.workers_joined.fetch_add(1, Ordering::SeqCst);
            } else {
                index += 1;
            }
        }
        match listener.accept() {
            Ok((socket, _)) => {
                if metrics.active.load(Ordering::SeqCst) >= capacity {
                    failure = Some("target active capacity exceeded".to_owned());
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                if let Err(error) = metrics.opened() {
                    failure = Some(error);
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                let (worker_stop, worker_metrics) = (Arc::clone(stop), Arc::clone(metrics));
                let worker = thread::Builder::new()
                    .name("tls-resource-target".into())
                    .spawn(move || {
                        let result = target_session(socket, &worker_stop, &worker_metrics);
                        worker_metrics.active.fetch_sub(1, Ordering::SeqCst);
                        if result.is_err() {
                            worker_metrics.failed.fetch_add(1, Ordering::SeqCst);
                        }
                        result
                    });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        metrics.active.fetch_sub(1, Ordering::SeqCst);
                        failure = Some(err(error));
                        stop.store(true, Ordering::SeqCst);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                failure = Some(err(error));
                stop.store(true, Ordering::SeqCst);
            }
        }
    }
    for worker in workers {
        match worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                failure.get_or_insert(error);
            }
            Err(_) => {
                failure.get_or_insert("target worker panic".to_owned());
            }
        }
        metrics.workers_joined.fetch_add(1, Ordering::SeqCst);
    }
    drop(listener);
    failure.map_or(Ok(()), Err)
}
fn read_frame(
    socket: &mut TcpStream,
    buffer: &mut [u8],
    stop: &AtomicBool,
) -> Result<Option<usize>, String> {
    let mut filled = 0;
    while filled < buffer.len() {
        if stop.load(Ordering::SeqCst) {
            return Ok(None);
        }
        match socket.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(Some(0)),
            Ok(0) => return Err("truncated application frame".to_owned()),
            Ok(n) => filled += n,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(err(error)),
        }
    }
    Ok(Some(filled))
}
fn target_session(
    mut socket: TcpStream,
    stop: &AtomicBool,
    metrics: &Metrics,
) -> Result<(), String> {
    bound(&socket)?;
    socket.set_read_timeout(Some(POLL)).map_err(err)?;
    let mut buffer = vec![0; FRAME];
    loop {
        match read_frame(&mut socket, &mut buffer, stop)? {
            None => return Ok(()),
            Some(0) => {
                socket.shutdown(Shutdown::Write).map_err(err)?;
                metrics.completed.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            Some(n) => {
                metrics.read_bytes.fetch_add(n, Ordering::SeqCst);
            }
        }
        if buffer.iter().all(|byte| *byte == PEER_ABORT) {
            metrics.expected_faults.fetch_add(1, Ordering::SeqCst);
            socket.shutdown(Shutdown::Both).map_err(err)?;
            return Ok(());
        }
        let download_end = buffer.iter().all(|byte| *byte == DOWNLOAD_END);
        if !download_end && !buffer.iter().all(|byte| *byte == PAYLOAD) {
            return Err("target frame bytes differ".to_owned());
        }
        socket.write_all(&buffer).map_err(err)?;
        metrics.written_bytes.fetch_add(FRAME, Ordering::SeqCst);
        metrics.exchanges.fetch_add(1, Ordering::SeqCst);
        if download_end {
            socket.shutdown(Shutdown::Write).map_err(err)?;
            metrics.download_ends.fetch_add(1, Ordering::SeqCst);
            if read_frame(&mut socket, &mut buffer, stop)? != Some(FRAME)
                || !buffer.iter().all(|byte| *byte == PAYLOAD)
            {
                return Err("late reverse frame after target EOF differs".to_owned());
            }
            metrics.read_bytes.fetch_add(FRAME, Ordering::SeqCst);
            if read_frame(&mut socket, &mut buffer, stop)? != Some(0) {
                return Err("late upload did not end cleanly".to_owned());
            }
            metrics.completed.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
    }
}
fn target_role(config: &Value, output: &Path) -> Result<(), String> {
    let mut target = TargetOwner::start(
        address(config, "target")?,
        number(config, "concurrency")? + 8,
    )?;
    event(
        "target",
        "READY",
        0,
        json!({"address":target.address,"capacity":number(config,"concurrency")?+8}),
    )?;
    commands(|command, sequence, _| {
        match command {
            "SNAPSHOT" => event(
                "target",
                "SNAPSHOT",
                sequence,
                json!({"snapshot":target.metrics.snapshot()}),
            )?,
            "EXIT" => {
                target.shutdown()?;
                let data = json!({"snapshot":target.metrics.snapshot(),"listener_rebound":true,"all_workers_joined":true});
                save(&output.join("final.json"), &data)?;
                event("target", "STOPPED", sequence, data)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported target command {command}")),
        }
        Ok(false)
    })
}

struct RunEnd {
    sockets: Vec<TcpStream>,
    failure: Option<String>,
}
struct Generator {
    socks: SocketAddr,
    target: SocketAddr,
    capacity: usize,
    held: Vec<TcpStream>,
    run: Option<JoinHandle<RunEnd>>,
    stop: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
}
impl Generator {
    fn connect(&self) -> Result<TcpStream, String> {
        let socket = fixture::socks(self.socks, self.target, false, &[])?;
        self.metrics.opened()?;
        Ok(socket)
    }
    fn open(&mut self, count: usize) -> Result<(), String> {
        if self.run.is_some() || !self.held.is_empty() || count == 0 || count > self.capacity {
            return Err("invalid OPEN count/state".to_owned());
        }
        for _ in 0..count {
            let mut socket = self.connect()?;
            if let Err(error) = exchange(&mut socket, PAYLOAD, &self.metrics) {
                self.metrics.active.fetch_sub(1, Ordering::SeqCst);
                return Err(error);
            }
            self.held.push(socket);
        }
        Ok(())
    }
    fn collect(&mut self) -> Result<(), String> {
        if let Some(run) = self.run.take() {
            let result = run.join().map_err(|_| "generator owner panic".to_owned())?;
            self.held = result.sockets;
            if let Some(error) = result.failure {
                return Err(error);
            }
        }
        Ok(())
    }
    fn start_run(&mut self, milliseconds: usize, sequence: usize) -> Result<(), String> {
        if self.run.as_ref().is_some_and(JoinHandle::is_finished) {
            self.collect()?;
        }
        if self.run.is_some() || self.held.is_empty() || milliseconds == 0 || milliseconds > 660_000
        {
            return Err("invalid RUN duration/state".to_owned());
        }
        self.stop.store(false, Ordering::SeqCst);
        let sockets = std::mem::take(&mut self.held);
        let count = sockets.len();
        let stop = Arc::clone(&self.stop);
        let metrics = Arc::clone(&self.metrics);
        self.run = Some(
            thread::Builder::new()
                .name("tls-resource-generator-owner".into())
                .spawn(move || generator_run(sockets, milliseconds, sequence, &stop, &metrics))
                .map_err(|error| {
                    self.metrics.active.fetch_sub(count, Ordering::SeqCst);
                    err(error)
                })?,
        );
        Ok(())
    }
    fn drain(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        let collect = self.collect();
        let mut failure = collect.err();
        let deadline = Instant::now() + IO;
        for socket in self.held.drain(..) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = socket.shutdown(Shutdown::Both);
                self.metrics.active.fetch_sub(1, Ordering::SeqCst);
                self.metrics.failed.fetch_add(1, Ordering::SeqCst);
                failure.get_or_insert("generator aggregate drain deadline".to_owned());
                continue;
            }
            let _ = socket.set_read_timeout(Some(remaining));
            let _ = socket.set_write_timeout(Some(remaining));
            if let Err(error) = finish(socket, &self.metrics) {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
    fn churn(&self, download: bool) -> Result<Value, String> {
        let mut socket = self.connect()?;
        let result = (|| {
            let peer_addr = socket.local_addr().map_err(err)?;
            let core_addr = socket.peer_addr().map_err(err)?;
            exchange(
                &mut socket,
                if download { DOWNLOAD_END } else { PAYLOAD },
                &self.metrics,
            )?;
            if download {
                let mut probe = [0; 1];
                if socket.read(&mut probe).map_err(err)? != 0 {
                    return Err("expected target download EOF".to_owned());
                }
                thread::sleep(Duration::from_millis(1200));
                socket.write_all(&vec![PAYLOAD; FRAME]).map_err(err)?;
                self.metrics
                    .written_bytes
                    .fetch_add(FRAME, Ordering::SeqCst);
                self.metrics.download_ends.fetch_add(1, Ordering::SeqCst);
            }
            Ok(
                json!({"peer_addr":peer_addr,"core_addr":core_addr,"echo_exact":true,"orderly_end":true,"download_end":download,"up_bytes":if download {2*FRAME} else {FRAME},"down_bytes":FRAME}),
            )
        })();
        let closed = finish(socket, &self.metrics);
        result.and_then(|evidence| closed.map(|()| evidence))
    }
    fn fault(&self) -> Result<Value, String> {
        let mut socket = self.connect()?;
        let result = (|| {
            let peer_addr = socket.local_addr().map_err(err)?;
            let core_addr = socket.peer_addr().map_err(err)?;
            socket.write_all(&vec![PEER_ABORT; FRAME]).map_err(err)?;
            self.metrics
                .written_bytes
                .fetch_add(FRAME, Ordering::SeqCst);
            let mut probe = [0; 1];
            let outcome = match socket.read(&mut probe) {
                Ok(0) => json!({"kind":"Eof","raw_os_error":null}),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    json!({"kind":format!("{:?}",error.kind()),"raw_os_error":error.raw_os_error()})
                }
                Err(error) => return Err(err(error)),
                _ => return Err("test peer abort returned application bytes".to_owned()),
            };
            Ok(
                json!({"fault_peer_addr":peer_addr,"fault_core_addr":core_addr,"abort_outcome":outcome,"abort_frame_bytes":FRAME}),
            )
        })();
        drop(socket);
        self.metrics.active.fetch_sub(1, Ordering::SeqCst);
        let mut evidence = result?;
        self.metrics.expected_faults.fetch_add(1, Ordering::SeqCst);
        evidence["recovery"] = self.churn(false)?;
        if evidence["fault_peer_addr"] == evidence["recovery"]["peer_addr"] {
            return Err("fault and recovery must have distinct connection identities".to_owned());
        }
        Ok(evidence)
    }
}
impl Drop for Generator {
    fn drop(&mut self) {
        let _ = self.drain();
    }
}
fn exchange(socket: &mut TcpStream, byte: u8, metrics: &Metrics) -> Result<(), String> {
    let mut frame = vec![byte; FRAME];
    socket.write_all(&frame).map_err(err)?;
    metrics.written_bytes.fetch_add(FRAME, Ordering::SeqCst);
    frame.fill(0);
    socket.read_exact(&mut frame).map_err(err)?;
    metrics.read_bytes.fetch_add(FRAME, Ordering::SeqCst);
    if !frame.iter().all(|value| *value == byte) {
        return Err("generator echo bytes differ".to_owned());
    }
    metrics.exchanges.fetch_add(1, Ordering::SeqCst);
    Ok(())
}
fn finish(mut socket: TcpStream, metrics: &Metrics) -> Result<(), String> {
    let result = (|| {
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut probe = [0; 1];
        if socket.read(&mut probe).map_err(err)? != 0 {
            return Err("unexpected trailing echoed bytes".to_owned());
        }
        Ok(())
    })();
    metrics.active.fetch_sub(1, Ordering::SeqCst);
    if result.is_ok() {
        metrics.completed.fetch_add(1, Ordering::SeqCst);
    } else {
        metrics.failed.fetch_add(1, Ordering::SeqCst);
    }
    result
}
fn generator_run(
    sockets: Vec<TcpStream>,
    milliseconds: usize,
    sequence: usize,
    stop: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
) -> RunEnd {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(milliseconds as u64);
    let mut workers = Vec::new();
    let mut failure = None;
    for mut socket in sockets {
        let worker_stop = Arc::clone(stop);
        let worker_metrics = Arc::clone(metrics);
        let worker = thread::Builder::new()
            .name("tls-resource-generator".into())
            .spawn(move || {
                let mut failed = None;
                while !worker_stop.load(Ordering::SeqCst) {
                    if let Err(error) = exchange(&mut socket, PAYLOAD, &worker_metrics) {
                        worker_metrics.failed.fetch_add(1, Ordering::SeqCst);
                        worker_stop.store(true, Ordering::SeqCst);
                        failed = Some(error);
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(POLL);
                }
                (socket, failed)
            });
        match worker {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                metrics.active.fetch_sub(1, Ordering::SeqCst);
                metrics.failed.fetch_add(1, Ordering::SeqCst);
                stop.store(true, Ordering::SeqCst);
                failure.get_or_insert(err(error));
            }
        }
    }
    let mut sockets = Vec::new();
    for worker in workers {
        if let Ok((socket, failed)) = worker.join() {
            sockets.push(socket);
            if let Some(error) = failed {
                failure.get_or_insert(error);
            }
        } else {
            metrics.active.fetch_sub(1, Ordering::SeqCst);
            stop.store(true, Ordering::SeqCst);
            failure.get_or_insert("generator worker panic".to_owned());
        }
        metrics.workers_joined.fetch_add(1, Ordering::SeqCst);
    }
    let data = json!({"snapshot":metrics.snapshot(),"elapsed_ms":started.elapsed().as_millis(),"requested_ms":milliseconds,"error":failure});
    let _ = event("generator", "RUN_COMPLETE", sequence, data);
    if let Some(error) = &failure {
        let _ = event("generator", "ERROR", sequence, json!({"detail":error}));
    }
    RunEnd { sockets, failure }
}
fn generator_role(config: &Value, output: &Path) -> Result<(), String> {
    let mut generator = Generator {
        socks: address(config, "socks")?,
        target: address(config, "target")?,
        capacity: number(config, "concurrency")?,
        held: Vec::new(),
        run: None,
        stop: Arc::new(AtomicBool::new(false)),
        metrics: Arc::new(Metrics::default()),
    };
    event(
        "generator",
        "READY",
        0,
        json!({"capacity":generator.capacity,"frame_bytes":FRAME}),
    )?;
    commands(|command, sequence, value| {
        match command {
            "OPEN" => {
                let count = number(value, "count")?;
                generator.open(count)?;
                event(
                    "generator",
                    "READY_C",
                    sequence,
                    json!({"actual":generator.held.len(),"snapshot":generator.metrics.snapshot()}),
                )?;
            }
            "RUN" => {
                generator.start_run(number(value, "duration_ms")?, sequence)?;
                event(
                    "generator",
                    "RUNNING",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot()}),
                )?;
            }
            "SNAPSHOT" => event(
                "generator",
                "SNAPSHOT",
                sequence,
                json!({"snapshot":generator.metrics.snapshot(),"run_active":generator.run.as_ref().is_some_and(|run|!run.is_finished())}),
            )?,
            "CHURN" => {
                let evidence = generator.churn(value["direction"].as_str() == Some("download"))?;
                event(
                    "generator",
                    "CHURN_COMPLETE",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot(),"direction":value["direction"],"connection":evidence}),
                )?;
            }
            "FAULT" => {
                let mut evidence = generator.fault()?;
                evidence["snapshot"] = generator.metrics.snapshot();
                evidence["test_peer_abort"] = json!(true);
                evidence["recovery_exact"] = json!(true);
                event("generator", "FAULT_COMPLETE", sequence, evidence)?;
            }
            "DRAIN" => {
                generator.drain()?;
                event(
                    "generator",
                    "DRAINED",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot(),"all_workers_joined":true}),
                )?;
            }
            "EXIT" => {
                generator.drain()?;
                let data =
                    json!({"snapshot":generator.metrics.snapshot(),"all_workers_joined":true});
                save(&output.join("final.json"), &data)?;
                event("generator", "STOPPED", sequence, data)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported generator command {command}")),
        }
        Ok(false)
    })
}

pub(super) fn run() -> Result<(), String> {
    let path = PathBuf::from(
        std::env::var_os("WENEED_RAW_TLS_ROLE_CONFIG").ok_or("role config path required")?,
    );
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(err)?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("role config exceeds2MiB".to_owned());
    }
    let config: Value = serde_json::from_slice(&bytes).map_err(err)?;
    let role = field(&config, "role")?;
    let capacity = number(&config, "concurrency")?;
    if !(1..=256).contains(&capacity) {
        return Err("concurrency must be1..256".to_owned());
    }
    let output = PathBuf::from(field(&config, "output")?);
    fs::create_dir_all(&output).map_err(err)?;
    let result = match role {
        "client" | "server" => core_role(&config, role, &output),
        "target" => target_role(&config, &output),
        "generator" => generator_role(&config, &output),
        _ => Err("unknown role".to_owned()),
    };
    if let Err(error) = &result {
        let _ = event(role, "ERROR", 0, json!({"detail":error}));
    }
    result
}
