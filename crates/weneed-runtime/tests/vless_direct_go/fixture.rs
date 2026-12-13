// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TLS application endpoints and independently owned fixed-Go rendezvous.
use super::{fixed, runtime_api::*};
use weneed_protocols::reality_h2_peer::{
    ConfigDrivenNetworkBuildFailure, ConfigDrivenNetworkDependencies, ConfigDrivenRealityH2Policy,
    ConfigDrivenRealityH2Runtime, ConfigDrivenResolver, ConfigDrivenTcpDialer,
    RealityXhttpH2EndpointPolicy,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use weneed_config_adapter::{
    CoreConfigPlan, OutboundProtocolPlan, RealityPlan, RealityTargetPlan, StreamSecurityPlan,
    parse_native_config_json,
};
use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError,
    ResolveQuery, Resolver,
};

const IO: Duration = Duration::from_secs(12);
const PEER_SHA: &str = "697134c67d79b51b8dfa77a357747a8f76942ce717e1930ac28d8f5bc9571e5f";
const PEER_ENV: &str = "WENEED_DIRECT_PEER_BIN";

fn peer_binary() -> Result<PathBuf, String> {
    std::env::var_os(PEER_ENV)
        .map(PathBuf::from)
        .ok_or_else(|| format!("set {PEER_ENV} to the pinned peer binary path"))
}
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const PRIVATE: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const PUBLIC: &str = "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY";
const ROUND_LENGTHS: [usize; 3] = [4096, 32771, 65539];

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn save(path: &Path, value: &Value) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(err)?;
    file.write_all(&serde_json::to_vec_pretty(value).map_err(err)?)
        .map_err(err)
}
fn sha(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut output = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 15)]));
    }
    output
}
fn choice(name: &str, allowed: &[&str]) -> Result<String, String> {
    let value = std::env::var(name).map_err(err)?;
    if allowed.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(format!("invalid {name}: {value}"))
    }
}
fn choice_or(name: &str, allowed: &[&str], default: &str) -> Result<String, String> {
    match std::env::var(name) {
        Ok(value) if allowed.contains(&value.as_str()) => Ok(value),
        Ok(value) => Err(format!("invalid {name}: {value}")),
        Err(std::env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(error) => Err(err(error)),
    }
}
fn validate_entry(
    role: &str,
    security: &str,
    encryption: &str,
    carrier: &str,
    execution: &str,
) -> Result<(), String> {
    if security == "plain" && encryption == "none" {
        return Err("Go does not admit plaintext Vision without Encryption".into());
    }
    if carrier == "xhttp-h2"
        && (security != "reality" || encryption == "none" || execution != "sync")
    {
        return Err("xhttp-h2 Direct fixture requires Reality, Encryption and explicit sync execution (Core client / server API)".into());
    }
    if carrier == "raw" && execution == "sync" && (role != "rust-client" || security != "reality") {
        return Err("raw sync selection is the authenticated Reality client API only".into());
    }
    Ok(())
}
fn bind() -> Result<TcpListener, String> {
    let listener = weneed_protocols::test_ports::reserve_v4_tcp().map_err(err)?;
    let port = listener.local_addr().map_err(err)?.port();
    if [10808, 10812, 10814].contains(&port) {
        return Err("protected port selected".into());
    }
    Ok(listener)
}
fn address() -> Result<SocketAddr, String> {
    bind()?.local_addr().map_err(err)
}
fn wait_file(path: &Path, timeout: Duration) -> Result<Value, String> {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if path.exists() {
            return serde_json::from_slice(&fs::read(path).map_err(err)?).map_err(err);
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(format!("rendezvous timeout: {}", path.display()))
}
fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let a = part[0];
        let b = part.get(1).copied().unwrap_or(0);
        let c = part.get(2).copied().unwrap_or(0);
        out.push(char::from(T[usize::from(a >> 2)]));
        out.push(char::from(T[usize::from((a & 3) << 4 | b >> 4)]));
        if part.len() > 1 {
            out.push(char::from(T[usize::from((b & 15) << 2 | c >> 6)]));
        }
        if part.len() > 2 {
            out.push(char::from(T[usize::from(c & 63)]));
        }
    }
    out
}
fn encryption(mode: &str) -> Result<(String, String), String> {
    if mode == "none" {
        return Ok(("none".into(), "none".into()));
    }
    // Public test material, deliberately unrelated to any deployed credential.
    let secret = [0x6b_u8; 32];
    let public = weneed_vless_encryption::x25519_public_key(&secret).map_err(err)?;
    Ok((
        format!("mlkem768x25519plus.{mode}.0rtt.100-35-35.{}", b64(&public)),
        format!("mlkem768x25519plus.{mode}.60s.100-35-35.{}", b64(&secret)),
    ))
}

#[derive(Default)]
struct Capture {
    read: Vec<u8>,
    written: Vec<u8>,
    first_flight_sender: Option<Arc<FirstFlightReceipt>>,
    first_flight_receiver: Option<Arc<FirstFlightReceipt>>,
    whole_flight: Option<Arc<WholeFlight>>,
}

#[derive(Default)]
struct WholeFlightState {
    bytes: Vec<u8>,
    accepted_calls: Vec<usize>,
    socket_writes: Vec<usize>,
    flushed: bool,
    failed: bool,
}

#[derive(Default)]
struct WholeFlight(Mutex<WholeFlightState>);

impl WholeFlight {
    fn accept(&self, bytes: &[u8]) -> io::Result<Option<usize>> {
        let mut state = self.0.lock().unwrap();
        if state.failed {
            return Err(io::Error::other(
                "first flight already failed; replay forbidden",
            ));
        }
        if state.flushed {
            return Ok(None);
        }
        if state.bytes.len() + bytes.len() > weneed_vision_core::MAX_FRAME_BODY_LEN
            || state.accepted_calls.len() >= 64
        {
            state.failed = true;
            return Err(io::Error::other(
                "first flight exceeds the registered one-frame shape",
            ));
        }
        state.bytes.extend_from_slice(bytes);
        state.accepted_calls.push(bytes.len());
        Ok(Some(bytes.len()))
    }

    fn flush_to<S: Write>(&self, socket: &mut S, capture: &Arc<Mutex<Capture>>) -> io::Result<()> {
        let mut state = self.0.lock().unwrap();
        if state.failed {
            return Err(io::Error::other(
                "first flight already failed; replay forbidden",
            ));
        }
        if state.flushed || state.bytes.is_empty() {
            return socket.flush();
        }
        let mut offset = 0;
        while offset < state.bytes.len() {
            let count = match socket.write(&state.bytes[offset..]) {
                Ok(0) => {
                    state.failed = true;
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(count) => count,
                Err(error) => {
                    state.failed = true;
                    return Err(error);
                }
            };
            capture
                .lock()
                .unwrap()
                .written
                .extend_from_slice(&state.bytes[offset..offset + count]);
            state.socket_writes.push(count);
            offset += count;
        }
        if let Err(error) = socket.flush() {
            state.failed = true;
            return Err(error);
        }
        state.flushed = true;
        Ok(())
    }

    fn evidence(&self, directory: &Path, role: &str, inner: &str) -> Result<Value, String> {
        let state = self.0.lock().unwrap();
        let mut records = Vec::new();
        let mut cursor = 0;
        while cursor < state.bytes.len() {
            if cursor + 5 > state.bytes.len() {
                return Err("truncated first-flight TLS header".into());
            }
            let end = cursor
                + 5
                + usize::from(u16::from_be_bytes([
                    state.bytes[cursor + 3],
                    state.bytes[cursor + 4],
                ]));
            if end > state.bytes.len() {
                return Err("truncated first-flight TLS record".into());
            }
            records.push(json!({"offset":cursor,"end":end,"content_type":state.bytes[cursor],"bytes":end-cursor}));
            cursor = end;
        }
        let log = fs::read_to_string(directory.join("go.log")).map_err(err)?;
        let mut frames = Vec::new();
        for line in log.lines() {
            if let Some((_, tail)) = line.split_once("Xtls Unpadding new block, content ") {
                let words: Vec<_> = tail.split_whitespace().collect();
                if words.len() >= 5
                    && words[1] == "padding"
                    && words[3] == "command"
                    && let (Ok(content), Ok(command)) =
                        (words[0].parse::<usize>(), words[4].parse::<u8>())
                {
                    frames.push(json!({"content_bytes":content,"command":command,"log":line}));
                }
            }
        }
        let require_shape = role == "rust-server" && inner == "tls13";
        let complete_tls13_flight = records.first().is_some_and(|row| row["content_type"] == 22)
            && records.last().is_some_and(|row| row["content_type"] == 23);
        let coalesced = frames
            .first()
            .is_some_and(|frame| frame["content_bytes"].as_u64() == Some(state.bytes.len() as u64));
        let continued = frames.first().is_some_and(|frame| frame["command"] == 0);
        let valid = state.flushed
            && !state.failed
            && (!require_shape || (complete_tls13_flight && coalesced && continued));
        let evidence = json!({"mode":"whole-flight","receipt_enabled":false,"valid":valid,"first_flight_bytes":state.bytes.len(),"first_flight_sha256":sha(&state.bytes),"tls_records":records,"rustls_accepted_chunks":state.accepted_calls,"actual_socket_write_counts":state.socket_writes,
            "physical_write_is_not_read_proof":true,"shape_required":require_shape,"coalesced_rust_server_input_proven":require_shape.then_some(coalesced),"first_command_continue":require_shape.then_some(continued),"go_received_vision_frames":frames,
            "proof":"For Rust-server: first flight below MAX_FRAME_BODY_LEN, one production target read -> one batch -> one frame; actual peer content count maps the first complete wire prefix"});
        save(&directory.join("first-flight-shape.json"), &evidence)?;
        if valid {
            Ok(evidence)
        } else {
            Err("whole-flight activation shape/Continue not observed; cannot count this as coalesced coverage".into())
        }
    }
}

const FIRST_FLIGHT_RECORD_LIMIT: usize = 18 * 1024;

#[derive(Default)]
struct FirstFlightState {
    sent: Vec<u8>,
    received: Vec<u8>,
    record_bytes: Option<usize>,
    started: Option<Instant>,
    verified: Option<Instant>,
    released: Option<Instant>,
    deadline: Option<Instant>,
    error: Option<&'static str>,
}

#[derive(Default)]
struct FirstFlightReceipt {
    state: Mutex<FirstFlightState>,
    changed: Condvar,
}

impl FirstFlightReceipt {
    fn allowed_write(&self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock().unwrap();
        state.started.get_or_insert_with(Instant::now);
        // Inspect an already available header without manufacturing a five-byte
        // write. The fixed Go classifier requires a useful initial TLS chunk.
        if state.record_bytes.is_none() && state.sent.is_empty() && bytes.len() >= 5 {
            let length = usize::from(u16::from_be_bytes([bytes[3], bytes[4]])) + 5;
            if bytes[..3] != [22, 3, 3] || !(9..=FIRST_FLIGHT_RECORD_LIMIT).contains(&length) {
                state.error = Some("first target record is not a bounded TLS handshake record");
            } else {
                state.record_bytes = Some(length);
            }
        }
        loop {
            if let Some(error) = state.error {
                return Err(io::Error::other(error));
            }
            if state.released.is_some() {
                return Ok(bytes.len());
            }
            let next_boundary = state.record_bytes.unwrap_or(5);
            if state.sent.len() < next_boundary {
                return Ok(bytes.len().min(next_boundary - state.sent.len()));
            }
            if state
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                state.error =
                    Some("first ServerHello record was not received within the fixture I/O budget");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    state.error.unwrap(),
                ));
            }
            if state.verified.is_some() {
                state.released = Some(Instant::now());
                return Ok(bytes.len());
            }
            // The bound is the fixture's existing I/O budget. Only an exact
            // application-side receipt opens the gate; time passing cannot.
            let deadline = *state.deadline.get_or_insert_with(|| Instant::now() + IO);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.error =
                    Some("first ServerHello record was not received within the fixture I/O budget");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    state.error.unwrap(),
                ));
            }
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
    }

    fn sent(&self, bytes: &[u8]) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.released.is_some() {
            return Ok(());
        }
        if state.sent.len() + bytes.len() > FIRST_FLIGHT_RECORD_LIMIT {
            return Err(io::Error::other(
                "first TLS record exceeded the bounded receipt fixture",
            ));
        }
        state.sent.extend_from_slice(bytes);
        if state.sent.len() >= 5 && state.record_bytes.is_none() {
            let length = usize::from(u16::from_be_bytes([state.sent[3], state.sent[4]])) + 5;
            if state.sent[..3] != [22, 3, 3] || !(9..=FIRST_FLIGHT_RECORD_LIMIT).contains(&length) {
                state.error = Some("first target record is not a bounded TLS handshake record");
            } else {
                state.record_bytes = Some(length);
            }
        }
        if state.sent.len() > 5 && state.sent[5] != 2 {
            state.error = Some("first target TLS handshake is not ServerHello");
        }
        Self::verify(&mut state);
        self.changed.notify_all();
        state
            .error
            .map_or(Ok(()), |error| Err(io::Error::other(error)))
    }

    fn received(&self, bytes: &[u8]) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.verified.is_some() {
            return Ok(());
        }
        if state.received.len() + bytes.len() > FIRST_FLIGHT_RECORD_LIMIT {
            state.error = Some("first flight receipt exceeded its bounded record buffer");
        } else {
            state.received.extend_from_slice(bytes);
        }
        Self::verify(&mut state);
        self.changed.notify_all();
        state
            .error
            .map_or(Ok(()), |error| Err(io::Error::other(error)))
    }

    fn verify(state: &mut FirstFlightState) {
        let Some(length) = state.record_bytes else {
            return;
        };
        if state.sent.len() == length {
            let handshake_body = (usize::from(state.sent[6]) << 16)
                | (usize::from(state.sent[7]) << 8)
                | usize::from(state.sent[8]);
            if 9 + handshake_body != length {
                state.error =
                    Some("first TLS record must contain exactly one complete ServerHello");
                return;
            }
        }
        if state.sent.len() == length && state.received.len() >= length {
            if state.sent == state.received[..length] {
                state.verified.get_or_insert_with(Instant::now);
            } else {
                state.error =
                    Some("application first-record receipt differs from actual target bytes");
            }
        }
    }

    fn abort_if_pending(&self) {
        let mut state = self.state.lock().unwrap();
        if state.released.is_none() {
            state.error = Some("application ended before first-flight receipt");
        }
        self.changed.notify_all();
    }

    fn evidence(&self) -> Value {
        let state = self.state.lock().unwrap();
        let valid =
            state.error.is_none() && state.verified.is_some() && state.released >= state.verified;
        json!({"enabled":true,"valid":valid,"signal":"application Wire::read received the exact complete first target ServerHello TLS record",
            "record_bytes":state.record_bytes,"sent_prefix_bytes":state.sent.len(),"received_prefix_bytes":state.received.len(),
            "sent_prefix_sha256":sha(&state.sent),"received_prefix_sha256":sha(&state.received),
            "receipt_ms":state.verified.zip(state.started).map(|(at,start)|at.duration_since(start).as_millis()),
            "later_record_release_ms":state.released.zip(state.started).map(|(at,start)|at.duration_since(start).as_millis()),
            "io_bound_seconds":IO.as_secs(),"error":state.error})
    }
}
struct Wire<S = TcpStream> {
    socket: S,
    capture: Arc<Mutex<Capture>>,
}
impl<S: Read> Read for Wire<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.socket.read(buf)?;
        let receipt = {
            let mut capture = self.capture.lock().unwrap();
            capture.read.extend_from_slice(&buf[..n]);
            capture.first_flight_receiver.clone()
        };
        if let Some(receipt) = receipt {
            receipt.received(&buf[..n])?;
        }
        Ok(n)
    }
}
impl<S: Write> Write for Wire<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let whole_flight = self.capture.lock().unwrap().whole_flight.clone();
        if let Some(whole_flight) = whole_flight
            && let Some(count) = whole_flight.accept(buf)?
        {
            return Ok(count);
        }
        let receipt = self.capture.lock().unwrap().first_flight_sender.clone();
        let limit = receipt
            .as_ref()
            .map_or(Ok(buf.len()), |receipt| receipt.allowed_write(buf))?;
        let n = self.socket.write(&buf[..limit])?;
        self.capture
            .lock()
            .unwrap()
            .written
            .extend_from_slice(&buf[..n]);
        if let Some(receipt) = receipt {
            receipt.sent(&buf[..n])?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        let whole_flight = self.capture.lock().unwrap().whole_flight.clone();
        if let Some(whole_flight) = whole_flight {
            whole_flight.flush_to(&mut self.socket, &self.capture)
        } else {
            self.socket.flush()
        }
    }
}
impl Wire {
    fn new(socket: TcpStream, capture: Arc<Mutex<Capture>>) -> Result<Self, String> {
        socket.set_read_timeout(Some(IO)).map_err(err)?;
        socket.set_write_timeout(Some(IO)).map_err(err)?;
        socket.set_nodelay(true).map_err(err)?;
        Ok(Self { socket, capture })
    }
}
impl<S: Read> Wire<S> {
    fn drain(&mut self) -> Result<usize, String> {
        let mut bytes = Vec::new();
        self.read_to_end(&mut bytes).map_err(err)?;
        Ok(bytes.len())
    }
}
fn pattern(round: usize, reply: bool) -> Vec<u8> {
    (0..ROUND_LENGTHS[round])
        .map(|n| {
            let byte = n.wrapping_mul(37).wrapping_add(round * 19).to_le_bytes()[0];
            if reply { byte ^ 0xa7 } else { byte }
        })
        .collect()
}
fn tls_configs(inner: &str) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>), String> {
    let certified =
        rcgen::generate_simple_self_signed(vec!["direct.inner.test".into()]).map_err(err)?;
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let versions = if inner == "tls13" {
        vec![&rustls::version::TLS13]
    } else {
        vec![&rustls::version::TLS12]
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).map_err(err)?;
    let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&versions)
        .map_err(err)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(err)?;
    server.send_tls13_tickets = 0;
    Ok((Arc::new(client), Arc::new(server)))
}

struct Target {
    address: SocketAddr,
    capture: Arc<Mutex<Capture>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<Result<Value, String>>>,
}
impl Target {
    fn start(
        config: Arc<ServerConfig>,
        close: String,
        directory: PathBuf,
        receipt: Option<Arc<FirstFlightReceipt>>,
        whole_flight: Option<Arc<WholeFlight>>,
    ) -> Result<Self, String> {
        let listener = bind()?;
        let address = listener.local_addr().map_err(err)?;
        let capture = Arc::new(Mutex::new(Capture {
            first_flight_sender: receipt,
            whole_flight,
            ..Capture::default()
        }));
        let trace = Arc::clone(&capture);
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let result = (|| {
                let socket = fixed::accept_with_deadline(&listener, IO, &cancelled).map_err(err)?;
                socket.set_nonblocking(false).map_err(err)?;
                let wire = Wire::new(socket, trace)?;
                let mut tls = StreamOwned::new(ServerConnection::new(config).map_err(err)?, wire);
                let mut completed = 0;
                for round in 0..ROUND_LENGTHS.len() {
                    let expected = pattern(round, false);
                    let mut actual = vec![0; expected.len()];
                    tls.read_exact(&mut actual)
                        .map_err(|e| format!("target round {round}: {e}"))?;
                    if actual != expected {
                        return Err(format!("target round {round} plaintext mismatch"));
                    }
                    tls.write_all(&pattern(round, true)).map_err(err)?;
                    tls.flush().map_err(err)?;
                    completed += 1;
                }
                let mut one = [0];
                if tls.read(&mut one).map_err(err)? != 0 {
                    return Err("excess inner upload".into());
                }
                if close == "polite" {
                    tls.conn.send_close_notify();
                    tls.flush().map_err(err)?;
                }
                tls.sock.socket.shutdown(Shutdown::Write).map_err(err)?;
                // Inner EOF has a semantic TLS proof; still drain raw bytes to expose any tail.
                let after_inner_eof = tls.sock.drain()?;
                Ok(
                    json!({"rounds":completed,"tls":format!("{:?}",tls.conn.protocol_version()),
                    "inner_upload_close_notify":true,"raw_upload_tail_bytes":after_inner_eof,"raw_eof":true}),
                )
            })();
            save(
                &directory.join("target-result.json"),
                &json!({"valid":result.is_ok(),"facts":result.as_ref().ok(),"error":result.as_ref().err()}),
            )?;
            result
        });
        Ok(Self {
            address,
            capture,
            stop,
            join: Some(join),
        })
    }
    fn finish(&mut self) -> Result<Value, String> {
        self.join
            .take()
            .ok_or("target already joined")?
            .join()
            .map_err(|_| "target panic".to_owned())?
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.join.is_some() {
            let _ = self.finish();
        }
    }
}

fn socks(socks: SocketAddr, target: SocketAddr) -> Result<TcpStream, String> {
    let mut app = TcpStream::connect_timeout(&socks, IO).map_err(err)?;
    app.set_read_timeout(Some(IO)).map_err(err)?;
    app.set_write_timeout(Some(IO)).map_err(err)?;
    app.write_all(&[5, 1, 0]).map_err(err)?;
    let mut method = [0; 2];
    app.read_exact(&mut method).map_err(err)?;
    if method != [5, 0] {
        return Err("SOCKS method mismatch".into());
    }
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    app.write_all(&request).map_err(err)?;
    let mut reply = [0; 10];
    app.read_exact(&mut reply).map_err(err)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!("SOCKS response: {reply:?}"));
    }
    Ok(app)
}
fn exchange(
    socks_address: SocketAddr,
    target: SocketAddr,
    config: Arc<ClientConfig>,
    capture: Arc<Mutex<Capture>>,
    close: &str,
) -> Result<Value, String> {
    let wire = Wire::new(socks(socks_address, target)?, capture)?;
    exchange_wire(wire, config, close)
}
fn exchange_wire<S: Read + Write>(
    wire: Wire<S>,
    config: Arc<ClientConfig>,
    close: &str,
) -> Result<Value, String> {
    let conn = ClientConnection::new(
        config,
        ServerName::try_from("direct.inner.test").map_err(err)?,
    )
    .map_err(err)?;
    let mut tls = StreamOwned::new(conn, wire);
    for round in 0..ROUND_LENGTHS.len() {
        tls.write_all(&pattern(round, false))
            .map_err(|e| format!("client write round {round}: {e}"))?;
        tls.flush().map_err(err)?;
        let expected = pattern(round, true);
        let mut actual = vec![0; expected.len()];
        tls.read_exact(&mut actual)
            .map_err(|e| format!("client read round {round}: {e}"))?;
        if actual != expected {
            return Err(format!("client round {round} plaintext mismatch"));
        }
    }
    tls.conn.send_close_notify();
    tls.flush().map_err(err)?;
    let mut one = [0];
    let terminal = match tls.read(&mut one) {
        Ok(0) if close == "polite" => "verified_inner_close_notify",
        Err(e) if close == "abrupt" && e.kind() == io::ErrorKind::UnexpectedEof => {
            "expected_inner_truncation_eof"
        }
        other => return Err(format!("unexpected {close} inner terminal: {other:?}")),
    };
    let tail = tls.sock.drain()?;
    // The application transport is dropped when this exchange returns; this
    // is also valid for the synchronous protocol API, which has no SOCKS fd.
    Ok(
        json!({"rounds":ROUND_LENGTHS.len(),"round_lengths":ROUND_LENGTHS,
        "tls":format!("{:?}",tls.conn.protocol_version()),"terminal":terminal,
        "raw_download_tail_bytes":tail,"raw_eof":true}),
    )
}

struct SyncResponseGate {
    pending: Option<PendingPlainVlessOutbound<RealityClientStream>>,
    established: Option<EstablishedPlainVlessOutbound<RealityClientStream>>,
}
impl SyncResponseGate {
    fn response(&mut self) -> io::Result<&mut EstablishedPlainVlessOutbound<RealityClientStream>> {
        if self.established.is_none() {
            let pending = self
                .pending
                .take()
                .ok_or_else(|| io::Error::other("failed VLESS response owner"))?;
            self.established = Some(
                pending
                    .read_response()
                    .map_err(|error| io::Error::other(error.to_string()))?,
            );
        }
        self.established
            .as_mut()
            .ok_or_else(|| io::Error::other("VLESS response missing"))
    }
}
impl Read for SyncResponseGate {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.response()?.read(output)
    }
}
impl Write for SyncResponseGate {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if let Some(pending) = self.pending.as_mut() {
            pending.write(input)
        } else {
            self.response()?.write(input)
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        if let Some(pending) = self.pending.as_mut() {
            pending.flush()
        } else {
            self.response()?.flush()
        }
    }
}
impl VisionDirectIo for SyncResponseGate {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        if let Some(pending) = self.pending.as_ref() {
            pending.direct_capability()
        } else {
            self.established.as_ref().map_or(
                weneed_vision_core::RawBypassCapability::Unavailable,
                VisionDirectIo::direct_capability,
            )
        }
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.response()?.enter_direct_read()
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        if let Some(pending) = self.pending.as_mut() {
            pending.enter_direct_write()
        } else {
            self.response()?.enter_direct_write()
        }
    }
}
fn exchange_sync_raw(
    plan: &CoreConfigPlan,
    server: SocketAddr,
    target: SocketAddr,
    config: Arc<ClientConfig>,
    capture: Arc<Mutex<Capture>>,
    close: &str,
) -> Result<Value, String> {
    let outbound = plan.outbounds().first().ok_or("missing API outbound")?;
    let OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
        return Err("API outbound must be VLESS".into());
    };
    let Some(settings) = outbound.stream() else {
        return Err("API transport missing".into());
    };
    let StreamSecurityPlan::Reality(RealityPlan::Client(reality)) = settings.security() else {
        return Err("sync raw fixture requires authenticated Reality".into());
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(err)?;
    let connector = RealityClientConnector::from_plan_with_platform(
        reality,
        [26, 6, 27],
        provider,
        verifier,
        fixed::client_security().reality_deadlines(),
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
        ),
    )
    .map_err(err)?;
    let EstablishedRealityClient::RealityAuthenticated(stream) = connector
        .connect(server, weneed_reality_server_flight::CancellationToken::new())
        .map_err(err)?
    else {
        return Err("sync API Reality authentication fell back".into());
    };
    stream
        .tcp_stream()
        .set_read_timeout(Some(IO))
        .map_err(err)?;
    stream
        .tcp_stream()
        .set_write_timeout(Some(IO))
        .map_err(err)?;
    let runtime = VlessOutboundRuntime::from_plan(vless).map_err(err)?;
    let pending = runtime
        .send_request(
            stream,
            weneed_vless_wire::Destination {
                port: target.port(),
                address: weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .map_err(err)?;
    let VlessBodyMode::Vision { user_id } = pending.body_mode() else {
        return Err("sync API Vision body missing".into());
    };
    // Go can wait for the inner ClientHello before sending a VLESS response.
    // Gate only the first read, while preserving the production Vision writer.
    let socket = VisionStream::client(
        SyncResponseGate {
            pending: Some(pending),
            established: None,
        },
        user_id,
    );
    let mut result = exchange_wire(Wire { socket, capture }, config, close)?;
    result["entry"] = json!("authenticated-sync-raw-api");
    result["reality_authenticated"] = json!(true);
    Ok(result)
}

struct LocalResolver;
impl Resolver for LocalResolver {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "Direct fixture uses literal loopback addresses only",
        ))
    }
}
impl ConfigDrivenResolver for LocalResolver {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }
    fn cancel(&self) {}
}
struct LocalTargetDialer {
    target: SocketAddr,
    cancelled: Arc<AtomicBool>,
}
impl Dialer for LocalTargetDialer {
    type Connection = TcpStream;
    fn dial(&self, destination: &Destination) -> Result<TcpStream, DialError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(DialError::new("Direct fixture dial cancelled"));
        }
        if destination.network() != Network::Tcp
            || destination.host() != &Host::Ip(self.target.ip())
            || destination.port() != self.target.port()
        {
            return Err(DialError::new(
                "Direct fixture rejected an unexpected target",
            ));
        }
        TcpStream::connect_timeout(&self.target, Duration::from_millis(50))
            .map_err(|error| DialError::new(error.to_string()))
    }
}
impl ConfigDrivenTcpDialer for LocalTargetDialer {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}
enum RustOwner {
    Core(CoreInstance),
    H2Api(Box<ConfigDrivenRealityH2Runtime>),
    SyncRawApi,
}
/// Actual server-engine evidence for a Core owner: the run report
/// plus the async observer snapshot that exists only when the real shared
/// async engine served the inbound. The configured "native" label alone is
/// no longer accepted, because earlier Vision×Encryption runs silently fell
/// back to the synchronous engine under the same label.
fn engine_evidence(
    report: Option<&VlessServerCoreReport>,
    snapshot: Option<&RawServerAsyncSnapshot>,
) -> Value {
    let (outer, execution, completed, failed, cancelled) = match report {
        Some(VlessServerCoreReport::Plain(report)) => (
            "plain",
            format!("{:?}", report.execution()),
            report.sessions_completed(),
            report.handshake_failures(),
            report.sessions_cancelled(),
        ),
        Some(VlessServerCoreReport::Reality(report)) => (
            "reality",
            // The observer is retained only by the async-engine service.
            if snapshot.is_some() {
                "AsyncShared"
            } else {
                "MissingObserver"
            }
            .to_owned(),
            report.authenticated_completed(),
            report.authenticated_failed(),
            report.authenticated_cancelled(),
        ),
        Some(VlessServerCoreReport::Tls(_)) | None => ("other", String::new(), 0, 0, 0),
        Some(VlessServerCoreReport::WebSocket(_) | VlessServerCoreReport::Group(_)) => {
            panic!("legacy RAW Direct fixture selected an unexpected WS server")
        }
        #[cfg(feature = "transport-grpc")]
        Some(VlessServerCoreReport::Grpc(_)) => {
            panic!("legacy RAW Direct fixture selected an unexpected gRPC server")
        }
        #[cfg(feature = "transport-httpupgrade")]
        Some(VlessServerCoreReport::HttpUpgrade(_)) => {
            panic!("legacy RAW Direct fixture selected an unexpected HTTPUpgrade server")
        }
        #[cfg(feature = "transport-legacy-http")]
        Some(VlessServerCoreReport::LegacyHttp(_)) => {
            panic!("legacy RAW Direct fixture selected an unexpected legacy HTTP server")
        }
        #[cfg(feature = "transport-mkcp")]
        Some(VlessServerCoreReport::Mkcp(_)) => {
            panic!("legacy RAW Direct fixture selected an unexpected mKCP server")
        }
        #[cfg(feature = "transport-quic")]
        Some(VlessServerCoreReport::Quic { .. }) => panic!("RAW Direct fixture selected QUIC"),
        #[cfg(feature = "transport-xhttp")]
        Some(VlessServerCoreReport::Xhttp(_)) => panic!("RAW Direct fixture selected XHTTP"),
        #[cfg(feature = "transport-xhttp-h3")]
        Some(VlessServerCoreReport::XhttpH3 { .. }) => panic!("RAW Direct fixture selected XHTTP/H3"),
    };
    let (
        snapshot_present,
        async_completed,
        direct_read,
        direct_write,
        raw_read,
        raw_written,
        reality_direct_read,
        reality_direct_write,
    ) = match snapshot {
        Some(snapshot) => {
            let reality = snapshot.reality.as_ref();
            (
                true,
                snapshot.sessions_completed,
                snapshot.encryption_direct_read_committed,
                snapshot.encryption_direct_write_committed,
                snapshot.encryption_direct_raw_read_bytes,
                snapshot.encryption_direct_raw_write_accepted_bytes,
                reality.map_or(0, |reality| reality.direct_read_committed),
                reality.map_or(0, |reality| reality.direct_write_committed),
            )
        }
        None => (false, 0, 0, 0, 0, 0, 0, 0),
    };
    json!({
        "outer": outer,
        "report_execution": execution,
        "snapshot_present": snapshot_present,
        "report_sessions_completed": completed,
        "report_sessions_failed": failed,
        "report_sessions_cancelled": cancelled,
        "async_sessions_completed": async_completed,
        "encryption_direct_read_committed": direct_read,
        "encryption_direct_write_committed": direct_write,
        "encryption_direct_raw_read_bytes": raw_read,
        "encryption_direct_raw_write_accepted_bytes": raw_written,
        "reality_direct_read_committed": reality_direct_read,
        "reality_direct_write_committed": reality_direct_write,
    })
}
impl RustOwner {
    fn shutdown(self) -> Result<Value, String> {
        match self {
            Self::Core(core) => {
                let snapshot = core.control().native_vless_server_snapshot();
                let report = core.shutdown().map_err(err)?;
                let valid = report.cleanup_failures().is_empty();
                let engine = engine_evidence(report.native_vless_server(), snapshot.as_ref());
                Ok(
                    json!({"kind":"Core","report":format!("{report:?}"),"cleanup_valid":valid,"cleanup_failures":report.cleanup_failures().len(),"engine":engine}),
                )
            }
            Self::SyncRawApi => Ok(
                json!({"kind":"authenticated-sync-raw-api","cleanup_valid":true,"stream_dropped_after_exchange":true,"core_instance":false}),
            ),
            Self::H2Api(runtime) => {
                let report = (*runtime).shutdown().map_err(err)?;
                let server = report.server().ok_or("H2 API server report missing")?;
                let h2 = report.h2();
                let endpoint = report.endpoint().ok_or("H2 API endpoint report missing")?;
                let valid = server.authenticated_started() > 0
                    && server.handshake_failures() == 0
                    && server.authenticated_failed() == 0
                    && server.worker_panics() == 0
                    && h2.parents_failed() == 0
                    && h2.accepted_requests() > 0
                    && h2.completed_requests() == h2.accepted_requests()
                    && h2.route_failures() == 0
                    && h2.legacy_failures() == 0
                    && h2.request_panics() == 0
                    && endpoint.applications_received() == 1
                    && endpoint.applications_started() == 1
                    && endpoint
                        .applications_end_of_stream()
                        .saturating_add(endpoint.applications_cancelled())
                        == 1
                    && endpoint.application_failures() == 0
                    && endpoint.application_panics() == 0
                    && endpoint.application_cleanup_failures() == 0
                    && endpoint.applications_aborted_on_shutdown() == 0
                    && !endpoint.shutdown_timed_out();
                Ok(
                    json!({"kind":"ConfigDrivenRealityH2Runtime","report":format!("{report:?}"),"cleanup_valid":valid,"core_instance":false}),
                )
            }
        }
    }
}
fn start_h2_api(
    plan: CoreConfigPlan,
    observation: SocketAddr,
    target: SocketAddr,
) -> Result<RustOwner, String> {
    let runtime = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        move |_: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                observation,
                LocalResolver,
                LocalTargetDialer {
                    target,
                    cancelled: Arc::new(AtomicBool::new(false)),
                },
                FirstAddress,
            ))
        },
        ConfigDrivenRealityH2Policy::new(
            RealityServerExecutionLimits::new(4, 2, Duration::from_millis(10)).map_err(err)?,
            RealityXhttpH2EndpointPolicy::new(
                8,
                4,
                Duration::from_millis(10),
                Duration::from_secs(3),
            )
            .map_err(err)?,
        ),
    )
    .map_err(err)?;
    Ok(RustOwner::H2Api(Box::new(runtime)))
}

fn native_encryption(mode: &str) -> Result<(Option<Value>, Option<Value>), String> {
    if mode == "none" {
        return Ok((None, None));
    }
    let secret = [0x6b_u8; 32];
    let public = weneed_vless_encryption::x25519_public_key(&secret).map_err(err)?;
    Ok((
        Some(json!({
            "scheme": "mlkem768x25519plus",
            "mode": mode,
            "rtt": "0rtt",
            "publicKeys": [b64(&public)],
            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
        })),
        Some(json!({
            "scheme": "mlkem768x25519plus",
            "mode": mode,
            "ticketSecs": 60,
            "privateKeys": [b64(&secret)],
            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
        })),
    ))
}

fn stream(security: &str, server: bool, observation: SocketAddr, carrier: &str) -> Value {
    let mut value = json!({"network":"raw","security":"none"});
    if security == "reality" {
        value["security"] = json!("reality");
        value["realitySettings"] = if server {
            json!({"target":observation.to_string(),"serverNames":["www.microsoft.com"],"privateKey":PRIVATE,"shortIds":["1020304050607080"]})
        } else {
            json!({"fingerprint":"chrome","serverName":"www.microsoft.com","publicKey":PUBLIC,"shortId":"1020304050607080"})
        };
    }
    if carrier == "xhttp-h2" {
        value["network"] = json!("xhttp");
        value["xhttpSettings"] = json!({"host":"www.microsoft.com","path":"/xhttp/","mode":"stream-one",
            "xPaddingBytes":100,"scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20});
    }
    value
}
fn native_transport(server: bool, carrier: &str) -> Value {
    if carrier == "xhttp-h2" {
        if server {
            json!({"type":"xhttp","settings":{"host":"www.microsoft.com","path":"/xhttp/","mode":"stream-one","httpVersions":["h2"],"padding":{"bytes":100}}})
        } else {
            json!({"type":"xhttp","settings":{"host":"www.microsoft.com","path":"/xhttp/","mode":"stream-one","httpVersion":"h2","padding":{"bytes":100}}})
        }
    } else {
        json!({"type":"tcp"})
    }
}
fn native_security(security: &str, server: bool, observation: SocketAddr) -> Value {
    if security == "reality" {
        if server {
            json!({"type":"reality","settings":{"dest":observation.to_string(),"serverNames":["www.microsoft.com"],"privateKey":PRIVATE,"shortIds":["1020304050607080"]}})
        } else {
            json!({"type":"reality","settings":{"fingerprint":"chrome","serverName":"www.microsoft.com","publicKey":PUBLIC,"shortId":"1020304050607080"}})
        }
    } else {
        json!({"type":"none"})
    }
}
fn server_json(
    address: SocketAddr,
    observation: SocketAddr,
    security: &str,
    mode: &str,
    decryption: &str,
    go: bool,
    carrier: &str,
) -> Value {
    if !go {
        let (_, native_dec) = native_encryption(mode).unwrap();
        let mut settings = json!({"users":[{"uuid":UUID,"flow":"vision"}]});
        if let Some(dec) = native_dec {
            settings["decryption"] = dec;
        }
        return json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "direct-test-server",
                "listen": {"address": "127.0.0.1", "port": address.port()},
                "protocol": "vless",
                "settings": settings,
                "transport": native_transport(true, carrier),
                "security": native_security(security, true, observation)
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
    }
    let mut value = json!({"inbounds":[{"tag":"direct-test-server","listen":"127.0.0.1","port":address.port(),
        "protocol":"vless","settings":{"clients":[{"id":UUID,"flow":"xtls-rprx-vision"}],"decryption":decryption},
        "streamSettings":stream(security,true,observation,carrier)}],"outbounds":[{"tag":"direct","protocol":"freedom"}]});
    value["log"] = json!({"loglevel":"debug"});
    // The pinned Go reference defaults to blocking private destinations
    // after a VLESS inbound. This fixture only targets literal IPv4
    // loopback TCP; its explicit rule takes precedence over that default.
    value["outbounds"][0]["settings"] = json!({
        "finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"]}]
    });
    value
}
fn client_json(
    address: SocketAddr,
    server: SocketAddr,
    security: &str,
    mode: &str,
    encryption: &str,
    go: bool,
    carrier: &str,
) -> Value {
    if !go {
        let (native_enc, _) = native_encryption(mode).unwrap();
        let mut settings = json!({"uuid":UUID,"flow":"vision"});
        if let Some(enc) = native_enc {
            settings["encryption"] = enc;
        }
        return json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "direct-test-socks",
                "listen": {"address": "127.0.0.1", "port": address.port()},
                "protocol": "socks",
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "proxy",
                "protocol": "vless",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": settings,
                "transport": native_transport(false, carrier),
                "security": native_security(security, false, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)))
            }],
            "route": {"final": "proxy"}
        });
    }
    let user = json!({"id":UUID,"flow":"xtls-rprx-vision","encryption":encryption});
    let settings =
        json!({"vnext":[{"address":server.ip().to_string(),"port":server.port(),"users":[user]}]});
    let mut value = json!({"inbounds":[{"tag":"direct-test-socks","listen":"127.0.0.1","port":address.port(),
        "protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"tag":"proxy","protocol":"vless",
        "settings":settings,"streamSettings":stream(security,false,SocketAddr::from((Ipv4Addr::LOCALHOST,1)),carrier)}]});
    value["log"] = json!({"loglevel":"debug"});
    value
}

/// Pure schema preflight for every carrier/body generated by this fixture.
/// It binds no sockets and starts no processes; Go's log field stays exclusive
/// to Go and Rust's flat VLESS client form stays exclusive to Rust.
#[test]
fn generated_rust_configs_are_accepted_by_the_strict_parser() {
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, 31001));
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 31002));
    let observation = SocketAddr::from((Ipv4Addr::LOCALHOST, 31003));
    for carrier in ["raw", "xhttp-h2"] {
        for security in ["plain", "reality"] {
            for mode in ["none", "native", "xorpub", "random"] {
                if validate_entry(
                    "rust-client",
                    security,
                    mode,
                    carrier,
                    if carrier == "raw" { "native" } else { "sync" },
                )
                .is_err()
                {
                    continue;
                }
                let (encryption, decryption) = encryption(mode).unwrap();
                let rust_client =
                    client_json(socks, server, security, mode, &encryption, false, carrier);
                let rust_server =
                    server_json(server, observation, security, mode, &decryption, false, carrier);
                for (role, config) in [("client", rust_client), ("server", rust_server)] {
                    assert!(config.get("log").is_none());
                    parse_native_config_json(&config.to_string())
                        .unwrap_or_else(|error| panic!("{role}/{security}/{mode}: {error}"));
                }
                let go_client =
                    client_json(socks, server, security, mode, &encryption, true, carrier);
                let go_server =
                    server_json(server, observation, security, mode, &decryption, true, carrier);
                assert_eq!(go_client["log"]["loglevel"], "debug");
                assert_eq!(go_server["log"]["loglevel"], "debug");
                assert!(go_client["outbounds"][0]["settings"]["vnext"].is_array());
                assert_eq!(
                    go_server["outbounds"][0]["settings"]["finalRules"],
                    json!([{"action":"allow","network":"tcp","ip":["127.0.0.1/32"]}])
                );
            }
        }
    }
    assert!(validate_entry("rust-client", "reality", "random", "xhttp-h2", "native").is_err());
    assert!(validate_entry("rust-client", "reality", "none", "xhttp-h2", "sync").is_err());
    assert!(validate_entry("rust-server", "reality", "none", "raw", "sync").is_err());
}
fn command_evidence(
    directory: &Path,
    inner: &str,
    filename: &str,
    settle: bool,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let result = loop {
        let text = fs::read_to_string(directory.join("go.log")).map_err(err)?;
        let sent: Vec<_> = text
            .lines()
            .filter(|l| l.contains("XtlsPadding ") && l.split_whitespace().last() == Some("2"))
            .collect();
        let received: Vec<_> = text
            .lines()
            .filter(|l| l.contains("Xtls Unpadding new block,") && l.ends_with("command 2"))
            .collect();
        let tls13 = text.contains("XtlsFilterTls found tls 1.3!");
        let valid = if inner == "tls13" {
            tls13 && !sent.is_empty() && !received.is_empty()
        } else {
            !tls13 && sent.is_empty() && received.is_empty()
        };
        let result = json!({"valid":valid,"go_tls13_classification":tls13,"go_sent_direct":sent,"go_received_direct":received});
        if !settle || inner != "tls13" || valid || Instant::now() >= deadline {
            break result;
        }
        thread::sleep(Duration::from_millis(20));
    };
    save(&directory.join(filename), &result)?;
    if result["valid"] != true {
        return Err(format!("Direct command evidence failed for {inner}"));
    }
    Ok(result)
}
fn dump_capture(directory: &Path, label: &str, capture: &Capture) -> Result<(), String> {
    fs::write(directory.join(format!("{label}-read.bin")), &capture.read).map_err(err)?;
    fs::write(
        directory.join(format!("{label}-written.bin")),
        &capture.written,
    )
    .map_err(err)
}

pub(super) fn run() -> Result<(), String> {
    let directory =
        PathBuf::from(std::env::var_os("WENEED_DIRECT_CASE_DIR").ok_or("case directory required")?);
    if !directory.is_dir() {
        return Err("runner must create fresh case directory".into());
    }
    let result = run_case(&directory);
    // Always ask the original-handle owner to stop Go, including failed baselines.
    save(
        &directory.join("peer-stop.json"),
        &json!({"requested":true}),
    )?;
    let stopped = wait_file(
        &directory.join("peer-stopped.json"),
        Duration::from_secs(15),
    );
    // Inspect the final log after the original Go process is reaped. This also
    // catches late unexpected Direct markers in a TLS1.2 control, without
    // replacing an earlier causal business failure with a logging failure.
    let final_commands = choice("WENEED_DIRECT_INNER", &["tls13", "tls12"]).and_then(|inner| {
        command_evidence(&directory, &inner, "direct-evidence-final.json", false)
    });
    let final_result = match (result, stopped) {
        (Ok(mut facts), Ok(owner))
            if owner["reaped"] == true
                && owner["identity_valid"] == true
                && (owner["exit_code"] == 0 || owner["controlled_stop"] == true)
                && owner["listener_rebound"] == true =>
        {
            final_commands.map(|commands| {
                facts["post_stop_commands"] = commands;
                facts
            })
        }
        (Err(error), _) => Err(error),
        (_, other) => Err(format!("peer original-handle cleanup failed: {other:?}")),
    };
    save(
        &directory.join("result.json"),
        &json!({"valid":final_result.is_ok(),"facts":final_result.as_ref().ok(),"error":final_result.as_ref().err()}),
    )?;
    final_result.map(|_| ())
}

#[allow(
    clippy::too_many_lines,
    reason = "One bounded selected case retains its complete evidence and cleanup sequence"
)]
fn run_case(directory: &Path) -> Result<Value, String> {
    let role = choice("WENEED_DIRECT_ROLE", &["rust-client", "rust-server"])?;
    let security = choice("WENEED_DIRECT_SECURITY", &["plain", "reality"])?;
    let mode = choice(
        "WENEED_DIRECT_ENCRYPTION",
        &["none", "native", "xorpub", "random"],
    )?;
    let inner = choice("WENEED_DIRECT_INNER", &["tls13", "tls12"])?;
    let close = choice("WENEED_DIRECT_CLOSE", &["polite", "abrupt"])?;
    let carrier = choice_or("WENEED_DIRECT_CARRIER", &["raw", "xhttp-h2"], "raw")?;
    let execution = choice_or("WENEED_DIRECT_EXECUTION", &["native", "sync"], "native")?;
    let first_flight_mode = choice_or(
        "WENEED_DIRECT_FIRST_FLIGHT",
        &["receipt", "whole-flight"],
        "receipt",
    )?;
    validate_entry(&role, &security, &mode, &carrier, &execution)?;
    let peer = peer_binary()?;
    let hash = sha(&fs::read(&peer).map_err(err)?);
    if hash != PEER_SHA {
        return Err("GoClosefix binary hash mismatch".into());
    }
    let (encryption, decryption) = encryption(&mode)?;
    let observation = if security == "reality" {
        Some(fixed::ObservationTarget::spawn()?)
    } else {
        None
    };
    let observation_address = observation
        .as_ref()
        .map_or(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), |o| o.address);
    let (client_tls, server_tls) = tls_configs(&inner)?;
    let first_flight = (inner == "tls13" && first_flight_mode == "receipt")
        .then(|| Arc::new(FirstFlightReceipt::default()));
    let whole_flight =
        (first_flight_mode == "whole-flight").then(|| Arc::new(WholeFlight::default()));
    let mut target = Target::start(
        server_tls,
        close.clone(),
        directory.to_path_buf(),
        first_flight.clone(),
        whole_flight.clone(),
    )?;
    let server_address = address()?;
    let socks_address = address()?;
    let server = server_json(
        server_address,
        observation_address,
        &security,
        &mode,
        &decryption,
        role == "rust-client",
        &carrier,
    );
    let client = client_json(
        socks_address,
        server_address,
        &security,
        &mode,
        &encryption,
        role == "rust-server",
        &carrier,
    );
    let (rust_config, go_config, go_listen) = if role == "rust-client" {
        (&client, &server, server_address)
    } else {
        (&server, &client, socks_address)
    };
    save(&directory.join("rust.json"), rust_config)?;
    save(&directory.join("go.json"), go_config)?;
    save(
        &directory.join("case.json"),
        &json!({"role":role,"security":security,"encryption":mode,"inner":inner,"close":close,"carrier":carrier,"execution":execution,"first_flight_mode":first_flight_mode,
        "source":std::env::var("WENEED_DIRECT_SOURCE").map_err(err)?,"peer_path":peer.display().to_string(),"peer_sha256":hash,
        "peer_source":"043c58205ee866a86bf08a5d4f8223d5259f9013","target":target.address,"socks":socks_address,"server":server_address}),
    )?;
    let plan = parse_native_config_json(&rust_config.to_string()).map_err(err)?;
    let (owner, sync_raw_plan, rust_listener) =
        if role == "rust-client" && carrier == "raw" && execution == "sync" {
            (RustOwner::SyncRawApi, Some(plan), None)
        } else if role == "rust-server" && carrier == "xhttp-h2" {
            (
                start_h2_api(plan, observation_address, target.address)?,
                None,
                Some(server_address),
            )
        } else {
            let coverage = PlatformNetworkCoverage::none()
                .with(PlatformNetworkPurpose::RealityTcp)
                .with(PlatformNetworkPurpose::VlessRawTcp)
                .with(PlatformNetworkPurpose::FreedomTcp);
            let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
            let core_execution = if role == "rust-client" {
                if execution == "sync" {
                    CoreSocksExecutionMode::Sync
                } else {
                    CoreSocksExecutionMode::NativeVlessRawExperimental
                }
            } else {
                CoreSocksExecutionMode::NativeVlessRawServerExperimental
            };
            let mut builder = CoreInstanceBuilder::new(
                plan,
                fixed::NeverResolver,
                FirstAddress,
                platform,
                fixed::core_policy(),
            )
            .with_socks_execution_mode(core_execution);
            if role == "rust-client" && security == "reality" {
                builder = builder.with_vless_client(fixed::client_security());
            }
            let core = builder.prepare().map_err(err)?.start().map_err(err)?;
            let listener = if role == "rust-client" {
                socks_address
            } else {
                server_address
            };
            (RustOwner::Core(core), None, Some(listener))
        };
    let app_capture = Arc::new(Mutex::new(Capture {
        first_flight_receiver: first_flight.clone(),
        ..Capture::default()
    }));
    let application = (|| {
        save(
            &directory.join("peer-request.json"),
            &json!({"binary":peer.display().to_string(),"sha256":PEER_SHA,"config":directory.join("go.json"),"listen":go_listen}),
        )?;
        let ready = wait_file(&directory.join("peer-ready.json"), Duration::from_secs(20))?;
        if ready["ready"] != true {
            return Err(format!("peer not ready: {ready}"));
        }
        if let Some(plan) = sync_raw_plan.as_ref() {
            exchange_sync_raw(
                plan,
                server_address,
                target.address,
                client_tls,
                Arc::clone(&app_capture),
                &close,
            )
        } else {
            exchange(
                socks_address,
                target.address,
                client_tls,
                Arc::clone(&app_capture),
                &close,
            )
        }
    })();
    if application.is_err()
        && let Some(receipt) = &first_flight
    {
        receipt.abort_if_pending();
    }
    let first_flight_result = first_flight
        .as_ref()
        .map_or(json!({"enabled":false,"valid":true}), |receipt| {
            receipt.evidence()
        });
    save(
        &directory.join("first-flight-receipt.json"),
        &first_flight_result,
    )?;
    save(
        &directory.join("client-result.json"),
        &json!({"valid":application.is_ok(),"facts":application.as_ref().ok(),"error":application.as_ref().err()}),
    )?;
    // Core stop is after the application has closed its socket on both success and error.
    let target_result = target.finish();
    let core_report = owner.shutdown()?;
    save(&directory.join("core-result.json"), &core_report)?;
    let observation_result = observation
        .map(fixed::ObservationTarget::shutdown)
        .transpose();
    let app = app_capture.lock().unwrap();
    let remote = target.capture.lock().unwrap();
    dump_capture(directory, "client", &app)?;
    dump_capture(directory, "target", &remote)?;
    let download_exact = app.read == remote.written;
    let upload_exact = remote.read == app.written;
    save(
        &directory.join("wire-result.json"),
        &json!({"download_wire_exact":download_exact,"upload_wire_exact":upload_exact,
        "client_read":app.read.len(),"target_written":remote.written.len(),"client_written":app.written.len(),"target_read":remote.read.len(),
        "client_read_sha256":sha(&app.read),"target_written_sha256":sha(&remote.written),"client_written_sha256":sha(&app.written),"target_read_sha256":sha(&remote.read)}),
    )?;
    // Preserve Direct evidence even when the pre-fix application path fails.
    let commands = command_evidence(directory, &inner, "direct-evidence.json", true);
    let first_flight_shape = whole_flight
        .as_ref()
        .map(|flight| flight.evidence(directory, &role, &inner))
        .transpose();
    application.as_ref().map_err(Clone::clone)?;
    target_result.as_ref().map_err(Clone::clone)?;
    if first_flight_result["valid"] != true {
        return Err("first-flight application receipt was not proven".into());
    }
    observation_result?;
    if core_report["cleanup_valid"] != true {
        return Err("Rust owner cleanup/accounting predicate failed".into());
    }
    if role == "rust-server" && carrier == "raw" {
        let engine = &core_report["engine"];
        if engine["snapshot_present"] != true {
            return Err(format!(
                "rust-server raw case did not run the actual async engine: {engine}"
            ));
        }
        if engine["report_execution"] != "AsyncShared" {
            return Err(format!(
                "rust-server raw case selected a non-async engine: {engine}"
            ));
        }
        if engine["report_sessions_completed"] != 1
            || engine["report_sessions_failed"] != 0
            || engine["async_sessions_completed"] != 1
        {
            return Err(format!(
                "rust-server session completion/failure mismatch: {engine}"
            ));
        }
        let expect_direct = inner == "tls13" && mode != "none";
        let commits = (
            engine["encryption_direct_read_committed"]
                .as_u64()
                .unwrap_or(0),
            engine["encryption_direct_write_committed"]
                .as_u64()
                .unwrap_or(0),
        );
        let raw = (
            engine["encryption_direct_raw_read_bytes"]
                .as_u64()
                .unwrap_or(0),
            engine["encryption_direct_raw_write_accepted_bytes"]
                .as_u64()
                .unwrap_or(0),
        );
        if expect_direct {
            if commits != (1, 1) || raw.0 == 0 || raw.1 == 0 {
                return Err(format!(
                    "Vision×Encryption inner Direct evidence missing: {engine}"
                ));
            }
            if engine["reality_direct_read_committed"] != 0
                || engine["reality_direct_write_committed"] != 0
            {
                return Err(format!(
                    "inner Encryption Direct propagated to the outer Reality TLS: {engine}"
                ));
            }
        } else if commits != (0, 0) || raw != (0, 0) {
            return Err(format!(
                "unexpected inner Encryption Direct in the non-Direct control: {engine}"
            ));
        }
    }
    if !download_exact || !upload_exact {
        return Err(
            "inner TLS directional wire bytes differ (layer corruption or tail injection)".into(),
        );
    }
    let commands = commands?;
    let first_flight_shape = first_flight_shape?;
    if let Some(listener) = rust_listener {
        fixed::assert_rebind(listener, "Rust owner")?;
    }
    Ok(
        json!({"application":application?,"target":target_result?,"commands":commands,"download_wire_exact":true,"upload_wire_exact":true,
        "rust_listener_rebound":rust_listener.map(|_|true),"rust_owner":core_report,"rounds":3,"real_inner_tls":true,"first_flight_receipt":first_flight_result,"first_flight_shape":first_flight_shape}),
    )
}
