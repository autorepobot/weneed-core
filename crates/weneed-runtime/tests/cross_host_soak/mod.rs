// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test application framing and bounded state, not a new product protocol.
mod generator;
mod target;

use super::fixture::err;
use super::inner::{AppSocket, TlsConfigs, WireTotals};
use aws_lc_rs::digest::{Context, SHA256};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const FRAME: usize = 16 * 1024;
const CAPACITY: usize = 16;
const PER_CLASS: usize = 8;
const MAX_CONNECTIONS: usize = 200;
const MAX_FRAME_SEQUENCE: usize = 2_000;
const POLL: Duration = Duration::from_millis(100);
const IO: Duration = Duration::from_secs(30);
const JOIN_BOUND: Duration = Duration::from_secs(45);
const PACE: Duration = Duration::from_secs(1);
const LATE: Duration = Duration::from_millis(1200);
const MAGIC: &[u8; 8] = b"XHost001";
const ECHO: u8 = 0;
const UPLOAD_END: u8 = 1;
const DOWNLOAD_END: u8 = 2;
const LATE_DOWN: u8 = 3;
const LATE_UP: u8 = 4;
const EXPECT_CANCEL: usize = 1;
const EXPECT_RST: usize = 2;
const ACT_DRAIN: usize = 1;
const ACT_UPLOAD: usize = 2;
const ACT_DOWNLOAD: usize = 3;

fn request_due(last: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last) >= PACE
}

fn class_name(class: usize) -> &'static str {
    if class == 0 { "None" } else { "Vision" }
}
fn class(value: &Value) -> Result<usize, String> {
    match field(value, "class")? {
        "None" => Ok(0),
        "Vision" => Ok(1),
        _ => Err("class must be None or Vision".into()),
    }
}
fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("missing string {key}"))
}
fn number(value: &Value, key: &str) -> Result<usize, String> {
    value[key]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| format!("invalid integer {key}"))
}
fn address(value: &Value, key: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = field(value, key)?.parse().map_err(err)?;
    if !address.is_ipv4() || !address.ip().is_loopback() {
        return Err("role addresses must be IPv4 loopback".into());
    }
    Ok(address)
}
fn event(role: &str, name: &str, sequence: usize, mut data: Value) -> Result<(), String> {
    data["sequence"] = json!(sequence);
    data["pid"] = json!(std::process::id());
    let mut output = io::stdout().lock();
    writeln!(output, "{}", json!({"event":name,"role":role,"data":data})).map_err(err)?;
    output.flush().map_err(err)
}
fn commands(
    mut handle: impl FnMut(&str, usize, &Value) -> Result<bool, String>,
) -> Result<(), String> {
    let mut input = io::stdin().lock();
    let mut previous = 0;
    loop {
        let mut line = Vec::new();
        let read = Read::by_ref(&mut input)
            .take(16 * 1024 + 1)
            .read_until(b'\n', &mut line)
            .map_err(err)?;
        if read == 0 {
            return Err("control stdin closed before EXIT".into());
        }
        if line.len() > 16 * 1024 {
            return Err("control command exceeds16KiB".into());
        }
        let value: Value = serde_json::from_slice(&line).map_err(err)?;
        let sequence = number(&value, "sequence")?;
        if sequence <= previous {
            return Err("command sequences must increase".into());
        }
        previous = sequence;
        if handle(field(&value, "command")?, sequence, &value)? {
            return Ok(());
        }
    }
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn task_nonce(value: &Value) -> Result<[u8; 32], String> {
    let text = field(value, "nonce")?;
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("nonce must contain32 bytes encoded as64 hex digits".into());
    }
    let mut nonce = [0; 32];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(err)?;
    }
    if nonce == [0; 32] {
        return Err("all-zero nonce is not fresh task material".into());
    }
    Ok(nonce)
}

fn case_nonce(nonce: &[u8; 32], token: usize, class: usize, slot: usize) -> String {
    let mut digest = Context::new(&SHA256);
    digest.update(nonce);
    for number in [token, class, slot] {
        digest.update(&u64::try_from(number).unwrap().to_be_bytes());
    }
    hex(digest.finish().as_ref())
}

/// One mutable receipt per live worker; hashes never retain application frames.
struct Receipt {
    read: Context,
    written: Context,
    read_bytes: usize,
    written_bytes: usize,
    frames: usize,
    attempted_sequence: usize,
    phase: &'static str,
}
impl Default for Receipt {
    fn default() -> Self {
        Self {
            read: Context::new(&SHA256),
            written: Context::new(&SHA256),
            read_bytes: 0,
            written_bytes: 0,
            frames: 0,
            attempted_sequence: 0,
            phase: "first_frame",
        }
    }
}
impl Receipt {
    fn snapshot(&self) -> Value {
        json!({"read_bytes":self.read_bytes,"written_bytes":self.written_bytes,
            "read_sha256":hex(self.read.clone().finish().as_ref()),
            "written_sha256":hex(self.written.clone().finish().as_ref()),
            "confirmed_frames":self.frames,"attempted_sequence":self.attempted_sequence,
            "unconfirmed_tail_read_bytes":self.read_bytes % FRAME,
            "unconfirmed_tail_written_bytes":self.written_bytes % FRAME,"phase":self.phase})
    }
}
#[derive(Debug)]
struct Failure {
    phase: &'static str,
    kind: io::ErrorKind,
    detail: String,
    os_error: Option<i32>,
    app_read_zero: bool,
}
impl Failure {
    #[allow(
        clippy::needless_pass_by_value,
        reason = "map_err transfers the owned IO error into a terminal receipt"
    )]
    fn io(phase: &'static str, error: io::Error) -> Self {
        Self {
            phase,
            kind: error.kind(),
            detail: error.to_string(),
            os_error: error.raw_os_error(),
            app_read_zero: false,
        }
    }
    fn invalid(phase: &'static str, detail: &str) -> Self {
        Self {
            phase,
            kind: io::ErrorKind::InvalidData,
            detail: detail.into(),
            os_error: None,
            app_read_zero: false,
        }
    }
    fn read_zero(phase: &'static str) -> Self {
        let mut failure = Self::io(phase, io::Error::from(io::ErrorKind::UnexpectedEof));
        failure.app_read_zero = true;
        failure
    }
    fn snapshot(&self) -> Value {
        json!({"phase":self.phase,"kind":format!("{:?}",self.kind),"detail":self.detail,"os_error":self.os_error,
            "app_read_zero":self.app_read_zero,"normalized_as_clean_eof":false})
    }
}
fn expected_error(mode: usize, phase: &str, kind: io::ErrorKind) -> bool {
    matches!(mode, EXPECT_CANCEL | EXPECT_RST)
        && phase == "business"
        && matches!(
            kind,
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
        )
}
fn frame(token: usize, class: usize, slot: usize, sequence: usize, operation: u8, nonce: &[u8; 32]) -> [u8; FRAME] {
    let mut bytes = [0; FRAME];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..16].copy_from_slice(&u64::try_from(token).unwrap().to_be_bytes());
    bytes[16..24].copy_from_slice(&u64::try_from(sequence).unwrap().to_be_bytes());
    bytes[24] = u8::try_from(class).unwrap();
    bytes[25] = operation;
    bytes[26] = u8::try_from(slot).unwrap();
    bytes[32..64].copy_from_slice(nonce);
    let mut state = u64::try_from(token).unwrap()
        ^ u64::try_from(sequence).unwrap().rotate_left(23)
        ^ (u64::try_from(class).unwrap() << 48)
        ^ u64::try_from(slot).unwrap().rotate_left(37)
        ^ u64::from(operation)
        ^ u64::from_be_bytes(nonce[..8].try_into().unwrap())
        ^ 0x9e37_79b9_7f4a_7c15;
    for chunk in bytes[64..].as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *chunk = state.to_be_bytes();
    }
    bytes
}
fn decode(bytes: &[u8; FRAME], nonce: &[u8; 32]) -> Result<(usize, usize, usize, usize, u8), Failure> {
    if &bytes[..8] != MAGIC {
        return Err(Failure::invalid("validation", "frame magic mismatch"));
    }
    let token = usize::try_from(u64::from_be_bytes(bytes[8..16].try_into().unwrap()))
        .map_err(|_| Failure::invalid("validation", "token overflow"))?;
    let sequence = usize::try_from(u64::from_be_bytes(bytes[16..24].try_into().unwrap()))
        .map_err(|_| Failure::invalid("validation", "sequence overflow"))?;
    let class = usize::from(bytes[24]);
    let operation = bytes[25];
    let slot = usize::from(bytes[26]);
    if token == 0
        || token > MAX_CONNECTIONS
        || class > 1
        || slot >= PER_CLASS
        || sequence == 0
        || sequence > MAX_FRAME_SEQUENCE
        || operation > LATE_UP
    {
        return Err(Failure::invalid("validation", "frame header out of bounds"));
    }
    if *bytes != frame(token, class, slot, sequence, operation, nonce) {
        return Err(Failure::invalid(
            "validation",
            "exact application frame mismatch",
        ));
    }
    Ok((token, class, slot, sequence, operation))
}
fn write_frame(
    socket: &mut AppSocket,
    bytes: &[u8; FRAME],
    receipt: &mut Receipt,
) -> Result<(), Failure> {
    let mut offset = 0;
    while offset < FRAME {
        let count = socket
            .write(&bytes[offset..])
            .map_err(|e| Failure::io(receipt.phase, e))?;
        if count == 0 {
            return Err(Failure::invalid(receipt.phase, "zero application write"));
        }
        receipt.written.update(&bytes[offset..offset + count]);
        receipt.written_bytes += count;
        offset += count;
    }
    socket.flush().map_err(|e| Failure::io(receipt.phase, e))
}
fn read_frame(
    socket: &mut AppSocket,
    receipt: &mut Receipt,
    idle_timeout: bool,
    abort: impl Fn() -> bool,
) -> Result<Option<[u8; FRAME]>, Failure> {
    let mut bytes = [0; FRAME];
    let mut offset = 0;
    let mut started = None;
    let waiting = Instant::now();
    loop {
        if abort() {
            return Err(Failure::io(
                "business",
                io::Error::from(io::ErrorKind::ConnectionAborted),
            ));
        }
        match socket.read(&mut bytes[offset..]) {
            Ok(0) if offset == 0 => return Ok(None),
            Ok(0) => {
                return Err(Failure::read_zero(receipt.phase));
            }
            Ok(count) => {
                started.get_or_insert_with(Instant::now);
                receipt.read.update(&bytes[offset..offset + count]);
                receipt.read_bytes += count;
                offset += count;
                if offset == FRAME {
                    return Ok(Some(bytes));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if started.is_some_and(|t: Instant| t.elapsed() >= IO)
                    || (idle_timeout && waiting.elapsed() >= IO)
                {
                    return Err(Failure::io(receipt.phase, error));
                }
                // Generator's socket has IO timeout; target polls so ARM/ABORT stays responsive.
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Failure::io(receipt.phase, error)),
        }
    }
}
fn eof(socket: &mut AppSocket, receipt: &mut Receipt) -> Result<(), Failure> {
    socket
        .set_read_timeout(Some(IO))
        .map_err(|e| Failure::io(receipt.phase, e))?;
    let mut byte = [0; 1];
    if socket
        .read(&mut byte)
        .map_err(|e| Failure::io(receipt.phase, e))?
        != 0
    {
        return Err(Failure::invalid(
            receipt.phase,
            "unexpected bytes instead of directional EOF",
        ));
    }
    Ok(())
}
fn raw_eof(socket: &mut AppSocket, phase: &'static str) -> Result<(), Failure> {
    socket
        .raw_eof()
        .map_err(|detail| Failure::invalid(phase, &detail))
}
fn write_eof(socket: &mut AppSocket, phase: &'static str) -> Result<(), Failure> {
    socket
        .shutdown(Shutdown::Write)
        .map_err(|e| Failure::io(phase, e))
}

#[derive(Default)]
struct ClassMetrics {
    opened: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    confirmed_frames: AtomicUsize,
    read_bytes: AtomicUsize,
    written_bytes: AtomicUsize,
    completed: AtomicUsize,
    expected_terminals: AtomicUsize,
    replacements: AtomicUsize,
    halfcloses: AtomicUsize,
}
impl ClassMetrics {
    fn snapshot(&self) -> Value {
        json!({"opened":self.opened.load(Ordering::SeqCst),"active":self.active.load(Ordering::SeqCst),
            "peak":self.peak.load(Ordering::SeqCst),"confirmed_frames":self.confirmed_frames.load(Ordering::SeqCst),
            "read_bytes":self.read_bytes.load(Ordering::SeqCst),"written_bytes":self.written_bytes.load(Ordering::SeqCst),
            "completed":self.completed.load(Ordering::SeqCst),"expected_terminals":self.expected_terminals.load(Ordering::SeqCst),
            "replacements":self.replacements.load(Ordering::SeqCst),"halfcloses":self.halfcloses.load(Ordering::SeqCst)})
    }
}
struct Shared {
    task_id: String,
    nonce: [u8; 32],
    classes: [ClassMetrics; 2],
    wire: [Arc<WireTotals>; 2],
    opened: AtomicUsize,
    active: AtomicUsize,
    busy: AtomicUsize,
    running: AtomicBool,
    stop: AtomicBool,
    fatal: Mutex<Option<Value>>,
    journal: Mutex<File>,
    start: Instant,
    sessions: Mutex<BTreeMap<usize, Arc<Session>>>,
}
impl Shared {
    fn new(output: &Path, role: &str, config: &Value) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            task_id: field(config, "task_id")?.into(),
            nonce: task_nonce(config)?,
            classes: std::array::from_fn(|_| ClassMetrics::default()),
            wire: std::array::from_fn(|_| Arc::new(WireTotals::default())),
            opened: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            busy: AtomicUsize::new(0),
            running: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            fatal: Mutex::new(None),
            journal: Mutex::new(
                fs::OpenOptions::new().write(true).create_new(true)
                    .open(output.join(format!("{role}-session-ledger.jsonl"))).map_err(err)?,
            ),
            start: Instant::now(),
            sessions: Mutex::new(BTreeMap::new()),
        }))
    }
    fn admit(&self, class: usize) -> Result<(), String> {
        if self.opened.load(Ordering::SeqCst) >= MAX_CONNECTIONS
            || self.active.load(Ordering::SeqCst) >= CAPACITY
            || self.classes[class].active.load(Ordering::SeqCst) >= PER_CLASS
        {
            return Err("connection/admission bound exceeded".into());
        }
        self.opened.fetch_add(1, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        let metrics = &self.classes[class];
        metrics.opened.fetch_add(1, Ordering::SeqCst);
        let active = metrics.active.fetch_add(1, Ordering::SeqCst) + 1;
        metrics.peak.fetch_max(active, Ordering::SeqCst);
        Ok(())
    }
    fn snapshot(&self) -> Value {
        json!({"generation":1,"task_id":self.task_id,"nonce":hex(&self.nonce),
            "clock_scope":"this_process_monotonic","elapsed_ms":self.start.elapsed().as_millis(),
            "opened":self.opened.load(Ordering::SeqCst),"active":self.active.load(Ordering::SeqCst),
            "workers_busy":self.busy.load(Ordering::SeqCst),"running":self.running.load(Ordering::SeqCst),
            "classes":{"None":self.classes[0].snapshot(),"Vision":self.classes[1].snapshot()},
            "wire":self.wire[0].snapshot(),"wire2":self.wire[1].snapshot(),"fatal":*self.fatal.lock().unwrap(),
            "slots":self.sessions.lock().unwrap().values().map(|s|s.identity()).collect::<Vec<_>>(),
            "bounds":{"live_sessions":CAPACITY,"connections":MAX_CONNECTIONS,"wire_receipts":1000,"frame_bytes":FRAME,
                "per_session_request_interval_ms":1000,"retained_frames":0,"retained_events":0}})
    }
    fn fail(&self, failure: Value) {
        let mut fatal = self.fatal.lock().unwrap();
        if fatal.is_none() {
            *fatal = Some(failure);
        }
    }
    fn check(&self) -> Result<(), String> {
        if let Some(failure) = self.fatal.lock().unwrap().as_ref() {
            return Err(format!("unexpected worker failure: {failure}"));
        }
        Ok(())
    }
    fn confirm(&self, session: &Session, receipt: &Receipt) {
        let metrics = &self.classes[session.class];
        metrics.read_bytes.fetch_add(
            receipt.read_bytes - session.read_bytes.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        metrics.written_bytes.fetch_add(
            receipt.written_bytes - session.written_bytes.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        metrics.confirmed_frames.fetch_add(
            receipt.frames - session.frames.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        session.progress(receipt);
    }
    fn terminal(
        &self,
        role: &str,
        session: &Session,
        receipt: &Receipt,
        outcome: &str,
        detail: &Value,
    ) {
        let metrics = &self.classes[session.class];
        metrics.read_bytes.fetch_add(
            receipt.read_bytes - session.read_bytes.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        metrics.written_bytes.fetch_add(
            receipt.written_bytes - session.written_bytes.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        session.progress(receipt);
        if outcome == "expected_fault" {
            metrics.expected_terminals.fetch_add(1, Ordering::SeqCst);
        } else if outcome == "halfclose" {
            metrics.halfcloses.fetch_add(1, Ordering::SeqCst);
        } else if outcome == "drained" {
            metrics.completed.fetch_add(1, Ordering::SeqCst);
        }
        session.terminal.store(true, Ordering::SeqCst);
        let record = json!({"role":role,"session":session.identity(),"outcome":outcome,"receipt":receipt.snapshot(),
            "detail":detail,"elapsed_ms":self.start.elapsed().as_millis()});
        let written = (|| {
            let mut file = self.journal.lock().unwrap();
            writeln!(file, "{record}").map_err(err)?;
            file.flush().map_err(err)
        })();
        if let Err(error) = written {
            self.fail(json!({"journal_error":error}));
        }
        metrics.active.fetch_sub(1, Ordering::SeqCst);
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.sessions.lock().unwrap().remove(&session.token);
        if let Err(error) = event(role, "SESSION_END", session.token, record) {
            self.fail(json!({"event_error":error}));
        }
    }
}
struct Session {
    nonce: [u8; 32],
    class: usize,
    slot: usize,
    token: usize,
    ordinal: usize,
    local: SocketAddr,
    peer: SocketAddr,
    expected: AtomicUsize,
    action: AtomicUsize,
    abort: AtomicBool,
    terminal: AtomicBool,
    action_sequence: AtomicUsize,
    first: AtomicBool,
    frames: AtomicUsize,
    read_bytes: AtomicUsize,
    written_bytes: AtomicUsize,
    raw: Mutex<Option<TcpStream>>,
    progress_receipt: Mutex<Value>,
    last_request: Mutex<Instant>,
}
impl Session {
    fn identity(&self) -> Value {
        let receipt = self.progress_receipt.lock().unwrap().clone();
        json!({"class":class_name(self.class),"slot":self.slot,"token":self.token,
            "task_nonce":hex(&self.nonce),"case_nonce":case_nonce(&self.nonce,self.token,self.class,self.slot),
            "admission_ordinal":self.ordinal,"local_addr":self.local,"peer_addr":self.peer,
            "first_frame_confirmed":self.first.load(Ordering::SeqCst),"terminal":self.terminal.load(Ordering::SeqCst),
            "confirmed_frames":receipt["confirmed_frames"].as_u64().unwrap_or(0),
            "read_bytes":receipt["read_bytes"].as_u64().unwrap_or(0),
            "written_bytes":receipt["written_bytes"].as_u64().unwrap_or(0),"expected_mode":self.expected.load(Ordering::SeqCst),
            "raw_socket_released":self.raw.lock().unwrap().is_none(),
            "receipt":receipt})
    }
    fn arm(&self, mode: usize) -> Result<(), String> {
        if !matches!(mode, EXPECT_CANCEL | EXPECT_RST)
            || !self.first.load(Ordering::SeqCst)
            || self.terminal.load(Ordering::SeqCst)
            || self.action.load(Ordering::SeqCst) != 0
        {
            return Err("ARM requires a confirmed live business slot".into());
        }
        self.expected
            .compare_exchange(0, mode, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| "slot already armed".to_owned())?;
        Ok(())
    }
    fn replacement_allowed(&self, retired_token: usize) -> bool {
        self.token == retired_token
            && self.terminal.load(Ordering::SeqCst)
            && (self.expected.load(Ordering::SeqCst) != 0
                || matches!(
                    self.action.load(Ordering::SeqCst),
                    ACT_UPLOAD | ACT_DOWNLOAD
                ))
    }
    fn progress(&self, receipt: &Receipt) {
        *self.progress_receipt.lock().unwrap() = receipt.snapshot();
        self.frames.store(receipt.frames, Ordering::SeqCst);
        self.read_bytes.store(receipt.read_bytes, Ordering::SeqCst);
        self.written_bytes
            .store(receipt.written_bytes, Ordering::SeqCst);
    }
}
fn expected_mode(value: &Value) -> Result<usize, String> {
    match field(value, "mode")? {
        "cancel" | "client-cancel" => Ok(EXPECT_CANCEL),
        "rst" | "adapter-close" => Ok(EXPECT_RST),
        _ => Err("mode must be cancel or rst".into()),
    }
}
fn session_identity(value: &Value) -> Result<(usize, usize, usize), String> {
    let class = class(value)?;
    let slot = number(value, "slot")?;
    let token = number(value, "token")?;
    if slot >= PER_CLASS || token == 0 || token > MAX_CONNECTIONS {
        return Err("session identity out of bounds".into());
    }
    Ok((class, slot, token))
}
fn wait_until(
    mut condition: impl FnMut() -> bool,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let start = Instant::now();
    while !condition() {
        if start.elapsed() >= timeout {
            return Err(format!("{label} exceeded bound"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}
pub(super) fn run() -> Result<(), String> {
    let path = std::env::var_os("WENEED_E2_ROLE_CONFIG").ok_or("role config path required")?;
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(err)?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("role config exceeds2MiB".into());
    }
    let config: Value = serde_json::from_slice(&bytes).map_err(err)?;
    if !matches!(field(&config, "profile")?, "XP-Mix" | "XR-Mix")
        || number(&config, "concurrency")? != CAPACITY
    {
        return Err("device supports registered XP-Mix/XR-Mix C16 only".into());
    }
    let output = Path::new(field(&config, "output")?);
    fs::create_dir_all(output).map_err(err)?;
    let role = field(&config, "role")?;
    let result = match role {
        "generator" => generator::run(&config, output),
        "target" => target::run(&config, output),
        _ => Err("new device only owns generator/target".into()),
    };
    if let Err(error) = &result {
        let _ = event(role, "ERROR", 0, json!({"detail":error}));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_host_soak_exact_frames_bind_nonce_token_class_sequence_and_operation() {
        let nonce = [0x5a; 32];
        for class in 0..2 {
            for operation in 0..=LATE_UP {
                let original = frame(17, class, 3, 42, operation, &nonce);
                assert_eq!(decode(&original, &nonce).unwrap(), (17, class, 3, 42, operation));
                assert!(decode(&original, &[0x5b;32]).is_err());
                for index in [0, 8, 16, 24, 25, 26, 31, 32, 63, 9000, FRAME - 1] {
                    let mut corrupt = original;
                    corrupt[index] ^= 1;
                    assert!(decode(&corrupt, &nonce).is_err());
                }
            }
        }
    }
    #[test]
    fn cross_host_soak_fault_policy_never_accepts_timeout_validation_or_unarmed_error() {
        for mode in [EXPECT_CANCEL, EXPECT_RST] {
            assert!(expected_error(
                mode,
                "business",
                io::ErrorKind::ConnectionReset
            ));
            assert!(expected_error(
                mode,
                "business",
                io::ErrorKind::UnexpectedEof
            ));
            for kind in [
                io::ErrorKind::TimedOut,
                io::ErrorKind::WouldBlock,
                io::ErrorKind::InvalidData,
            ] {
                assert!(!expected_error(mode, "business", kind));
            }
            for phase in [
                "admission",
                "first_frame",
                "validation",
                "halfclose",
                "drain",
            ] {
                assert!(!expected_error(mode, phase, io::ErrorKind::ConnectionReset));
            }
        }
        assert!(!expected_error(
            0,
            "business",
            io::ErrorKind::ConnectionReset
        ));
    }
    #[test]
    fn cross_host_soak_connection_budget_covers_two_warm_and_one_formal_profile() {
        let planned = 2 * CAPACITY + CAPACITY + 4;
        assert_eq!(planned, 52);
        assert!(planned < MAX_CONNECTIONS);
        let configured_connection_bound =
            number(&json!({"limit":MAX_CONNECTIONS}), "limit").unwrap();
        assert!(configured_connection_bound < 1000);
        assert_eq!(frame(1, 0, 0, 1, ECHO, &[0x5a;32]).len(), FRAME);
    }
    #[test]
    fn cross_host_soak_slot_arm_and_replacement_require_exact_confirmed_terminal_identity() {
        let make = |token| Session {
            nonce: [0x5a;32],
            class: 0,
            slot: 0,
            token,
            ordinal: token,
            local: "127.0.0.1:10001".parse().unwrap(),
            peer: "127.0.0.1:10002".parse().unwrap(),
            expected: AtomicUsize::new(0),
            action: AtomicUsize::new(0),
            action_sequence: AtomicUsize::new(0),
            abort: AtomicBool::new(false),
            terminal: AtomicBool::new(false),
            first: AtomicBool::new(false),
            frames: AtomicUsize::new(0),
            read_bytes: AtomicUsize::new(0),
            written_bytes: AtomicUsize::new(0),
            raw: Mutex::new(None),
            progress_receipt: Mutex::new(Value::Null),
            last_request: Mutex::new(Instant::now()),
        };
        let selected = make(1);
        let healthy = make(2);
        assert!(selected.arm(EXPECT_CANCEL).is_err());
        selected.first.store(true, Ordering::SeqCst);
        healthy.first.store(true, Ordering::SeqCst);
        assert!(selected.arm(0).is_err());
        selected.arm(EXPECT_CANCEL).unwrap();
        assert!(selected.arm(EXPECT_RST).is_err());
        assert_eq!(healthy.expected.load(Ordering::SeqCst), 0);
        assert!(!selected.replacement_allowed(1));
        selected.terminal.store(true, Ordering::SeqCst);
        assert!(selected.replacement_allowed(1));
        assert!(!selected.replacement_allowed(2));
        assert!(!healthy.replacement_allowed(2));
        assert!(selected.arm(EXPECT_CANCEL).is_err());
    }
    #[test]
    fn cross_host_soak_request_pacing_never_catches_up_in_bursts() {
        let first = Instant::now();
        assert!(!request_due(first, first + Duration::from_millis(999)));
        assert!(request_due(first, first + PACE));
        let delayed = first + Duration::from_secs(7);
        assert!(request_due(first, delayed));
        assert!(!request_due(delayed, delayed));
        assert!(!request_due(delayed, delayed + Duration::from_millis(999)));
        assert!(request_due(delayed, delayed + PACE));
    }
    #[test]
    fn cross_host_soak_nonce_parser_and_selected_identity_reject_stale_tasks() {
        let good = json!({"nonce":"5a".repeat(32)});
        assert_eq!(task_nonce(&good).unwrap(), [0x5a;32]);
        for text in ["", "00", &"00".repeat(32), &"gg".repeat(32)] {
            assert!(task_nonce(&json!({"nonce":text})).is_err());
        }
        let nonce = [0x5a;32];
        let original = case_nonce(&nonce,1,0,0);
        for (token,class,slot) in [(2,0,0),(1,1,0),(1,0,1)] {
            assert_ne!(original,case_nonce(&nonce,token,class,slot));
        }
        assert_ne!(original,case_nonce(&[0x5b;32],1,0,0));
    }
}
