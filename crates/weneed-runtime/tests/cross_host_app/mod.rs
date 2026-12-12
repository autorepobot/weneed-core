// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portable application worker; carrier and Core ownership stay external.

mod case;
#[path = "../linux_dd_go/wire.rs"]
mod wire;

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wire::ReceiptGate;

const IO: Duration = Duration::from_secs(30);
const CASE_BOUND: Duration = Duration::from_mins(4);
const JOIN_BOUND: Duration = Duration::from_secs(45);
const ROUND_LENGTHS: [usize; 3] = [4096, 32771, 65539];
type Shared = Arc<Mutex<State>>;

#[derive(Clone)]
struct Config {
    role: String,
    case_id: String,
    task_id: String,
    nonce: [u8; 32],
    scenario: String,
    inner: String,
    first_flight: String,
    target: SocketAddr,
    socks: Option<SocketAddr>,
    material: PathBuf,
    output: PathBuf,
}

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("missing string {key}"))
}

fn number(value: &Value, key: &str) -> Result<usize, String> {
    usize::try_from(
        value[key]
            .as_u64()
            .ok_or_else(|| format!("missing number {key}"))?,
    )
    .map_err(err)
}

fn choice(value: &Value, key: &str, allowed: &[&str]) -> Result<String, String> {
    let selected = field(value, key)?;
    if !allowed.contains(&selected) {
        return Err(format!("unsupported {key}: {selected}"));
    }
    Ok(selected.into())
}

fn address(value: &Value, key: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = field(value, key)?.parse().map_err(err)?;
    if !address.is_ipv4() || !address.ip().is_loopback() {
        return Err(format!("{key} must be IPv4 loopback"));
    }
    Ok(address)
}

impl Config {
    fn parse(value: &Value) -> Result<Self, String> {
        let role = choice(value, "role", &["app-target", "app-generator"])?;
        let inner = choice(value, "inner", &["none", "tls12", "tls13"])?;
        let first_flight = choice(value, "first_flight", &["receipt", "whole-flight"])?;
        if first_flight == "whole-flight" && inner != "tls13" {
            return Err("whole-flight requires real inner TLS13".into());
        }
        Ok(Self {
            socks: if role == "app-generator" {
                Some(address(value, "socks")?)
            } else {
                None
            },
            role,
            case_id: field(value, "case_id")?.into(),
            task_id: field(value, "task_id")?.into(),
            nonce: nonce(field(value, "nonce")?)?,
            scenario: choice(
                value,
                "scenario",
                &["baseline", "upload-eof", "download-eof", "cancel"],
            )?,
            inner,
            first_flight,
            target: address(value, "target")?,
            material: PathBuf::from(value["material"].as_str().unwrap_or("")),
            output: PathBuf::from(field(value, "output")?),
        })
    }
}

struct State {
    started: Instant,
    facts: Value,
    socket: Option<TcpStream>,
}

impl State {
    fn new(config: &Config) -> Self {
        Self {
            started: Instant::now(),
            socket: None,
            facts: json!({"case_id":config.case_id,"role":config.role,
            "task_id":config.task_id,"case_nonce":hex(&config.nonce),"clock_scope":"this_process_monotonic",
            "scenario":config.scenario,"inner":config.inner,"first_flight":config.first_flight,
            "phase":"ready","round_lengths":ROUND_LENGTHS,"rounds":[],"progress":false,
            "worker_done":false,"worker_joined":false,"ok":false,"error":null,
            "read_eof":false,"write_eof":false,"delay_required_ms":1200}),
        }
    }
}

fn update(shared: &Shared, key: &str, value: Value) {
    shared.lock().unwrap().facts[key] = value;
}

fn phase(shared: &Shared, name: &str) {
    update(shared, "phase", json!(name));
}

fn snapshot(shared: &Shared) -> Value {
    let state = shared.lock().unwrap();
    let mut value = state.facts.clone();
    value["elapsed_ms"] = json!(state.started.elapsed().as_millis());
    value
}

fn event(role: &str, name: &str, sequence: usize, mut data: Value) -> Result<(), String> {
    data["sequence"] = json!(sequence);
    data["pid"] = json!(std::process::id());
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        serde_json::to_string(&json!({"role":role,"event":name,"data":data})).map_err(err)?
    )
    .map_err(err)?;
    stdout.flush().map_err(err)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    text
}

fn sha256(bytes: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
}

fn nonce(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("nonce must contain exactly32 bytes as64 hex digits".into());
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(err)?;
    }
    if bytes == [0; 32] {
        return Err("all-zero task nonce is not fresh material".into());
    }
    Ok(bytes)
}

fn listener(address: SocketAddr) -> Result<TcpListener, String> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(err)?;
    socket.set_reuse_address(true).map_err(err)?;
    socket.bind(&address.into()).map_err(err)?;
    socket.listen(8).map_err(err)?;
    socket.set_nonblocking(true).map_err(err)?;
    Ok(socket.into())
}

struct Owner {
    config: Config,
    shared: Shared,
    stop: Arc<AtomicBool>,
    listener: Option<TcpListener>,
    gate: Option<Arc<ReceiptGate>>,
    worker: Option<JoinHandle<()>>,
    started: bool,
}

impl Owner {
    fn new(config: Config) -> Result<Self, String> {
        let listener = if config.role == "app-target" {
            Some(listener(config.target)?)
        } else {
            None
        };
        let gate = (config.role == "app-target"
            && config.inner == "tls13"
            && config.first_flight == "receipt")
            .then(|| Arc::new(ReceiptGate::default()));
        Ok(Self {
            shared: Arc::new(Mutex::new(State::new(&config))),
            config,
            stop: Arc::new(AtomicBool::new(false)),
            listener,
            gate,
            worker: None,
            started: false,
        })
    }

    fn start(&mut self, sequence: usize) -> Result<(), String> {
        if self.started {
            return Err("one START permitted per fresh app role".into());
        }
        self.started = true;
        let listener = self
            .listener
            .as_ref()
            .map(TcpListener::try_clone)
            .transpose()
            .map_err(err)?;
        let config = self.config.clone();
        let shared = Arc::clone(&self.shared);
        let stop = Arc::clone(&self.stop);
        let gate = self.gate.clone();
        self.worker = Some(
            thread::Builder::new()
                .name("cross-host-app".into())
                .spawn(move || {
                    case::worker(
                        &config, listener, &shared, &stop, sequence, gate, None, false,
                    );
                })
                .map_err(err)?,
        );
        event(
            &self.config.role,
            "RUNNING",
            sequence,
            snapshot(&self.shared),
        )
    }

    fn join(&mut self) -> Result<(), String> {
        let started = Instant::now();
        while self.worker.as_ref().is_some_and(|worker| !worker.is_finished()) {
            if started.elapsed() >= JOIN_BOUND {
                return Err("app worker did not finish within45s join bound".into());
            }
            thread::sleep(Duration::from_millis(10));
        }
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| "app worker panic".to_owned())?;
            update(&self.shared, "worker_joined", json!(true));
        }
        Ok(())
    }

    fn disconnect(&self) -> Result<(), String> {
        if self.config.scenario != "cancel" || self.shared.lock().unwrap().facts["progress"] != true
        {
            return Err(
                "DISCONNECT requires cancel scenario and actual completed payload progress".into(),
            );
        }
        let state = self.shared.lock().unwrap();
        let socket = state.socket.as_ref().ok_or("app socket no longer active")?;
        socket.shutdown(Shutdown::Both).map_err(err)?;
        Ok(())
    }

    fn acknowledge(&self, command: &Value, sequence: usize) -> Result<(), String> {
        if field(command, "case_nonce")? != hex(&self.config.nonce)
            || field(command, "case_id")? != self.config.case_id
        {
            return Err("ACK belongs to another task case".into());
        }
        let data = snapshot(&self.shared);
        if data["reverse_received"] != true
            || field(command, "sha256")? != data["reverse_received_sha256"].as_str().unwrap_or("")
        {
            return Err("ACK requires this role's actual exact reverse receipt".into());
        }
        update(&self.shared, "reverse_receipt_acknowledged", json!(true));
        event(&self.config.role, "ACK_ACCEPTED", sequence, snapshot(&self.shared))
    }

    fn cleanup(&mut self) -> Result<bool, String> {
        self.join()?;
        self.listener.take();
        self.shared.lock().unwrap().socket.take();
        if self.config.role == "app-target" {
            drop(listener(self.config.target)?);
        }
        Ok(true)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(gate) = &self.gate {
            gate.abort();
        }
        if let Some(socket) = &self.shared.lock().unwrap().socket {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let _ = self.join();
    }
}

fn save(path: &Path, value: &Value) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(err)?;
    file.write_all(&serde_json::to_vec_pretty(value).map_err(err)?)
        .map_err(err)
}

#[allow(clippy::too_many_lines, reason = "One bounded role loop keeps sequence validation, receipt gate and owned cleanup auditable")]
pub(super) fn run() -> Result<(), String> {
    let config_path = PathBuf::from(
        std::env::var_os("WENEED_E2_ROLE_CONFIG").ok_or("fresh role config path required")?,
    );
    let mut bytes = Vec::new();
    fs::File::open(config_path)
        .map_err(err)?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("role config exceeds2MiB".into());
    }
    let config = Config::parse(&serde_json::from_slice::<Value>(&bytes).map_err(err)?)?;
    fs::create_dir_all(&config.output).map_err(err)?;
    let mut owner = Owner::new(config)?;
    let role = owner.config.role.clone();
    event(
        &role,
        "READY",
        0,
        json!({"target":owner.config.target,"worker_capacity":1,"snapshot":snapshot(&owner.shared)}),
    )?;
    let mut stdin = std::io::stdin().lock();
    let mut previous = 0;
    loop {
        let mut line = Vec::new();
        let read = Read::by_ref(&mut stdin)
            .take(16 * 1024 + 1)
            .read_until(b'\n', &mut line)
            .map_err(err)?;
        if read == 0 {
            return Err("stdin closed before EXIT".into());
        }
        if line.len() > 16 * 1024 {
            return Err("command exceeds16KiB".into());
        }
        let command: Value = serde_json::from_slice(&line).map_err(err)?;
        let sequence = number(&command, "sequence")?;
        if sequence <= previous {
            return Err("sequences must increase per app role".into());
        }
        previous = sequence;
        match field(&command, "command")? {
            "START" => owner.start(sequence)?,
            "SNAPSHOT" => event(&role, "SNAPSHOT", sequence, snapshot(&owner.shared))?,
            "RECEIPT" => {
                let gate = owner
                    .gate
                    .as_ref()
                    .ok_or("this app role has no receipt gate")?;
                gate.acknowledge(number(&command, "bytes")?, field(&command, "sha256")?)?;
                event(&role, "RECEIPT_ACCEPTED", sequence, gate.snapshot())?;
            }
            "DISCONNECT" => {
                owner.disconnect()?;
                event(
                    &role,
                    "DISCONNECTED",
                    sequence,
                    json!({"actual_shutdown_both":true}),
                )?;
            }
            "ACK" => owner.acknowledge(&command, sequence)?,
            "WAIT" => {
                owner.join()?;
                event(&role, "COMPLETE", sequence, snapshot(&owner.shared))?;
            }
            "EXIT" => {
                let rebound = owner.cleanup()?;
                let mut data = snapshot(&owner.shared);
                data["listener_rebound"] = json!(rebound);
                data["all_workers_joined"] = json!(true);
                save(&owner.config.output.join("final.json"), &data)?;
                event(&role, "STOPPED", sequence, data.clone())?;
                if data["worker_done"] != true || data["ok"] != true {
                    return Err(format!("app case failed: {}", data["error"]));
                }
                return Ok(());
            }
            other => return Err(format!("unsupported app command {other}")),
        }
    }
}

pub(super) fn self_check() -> Result<(), String> {
    case::self_check()
}
