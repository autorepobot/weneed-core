#![cfg(any(windows, target_os = "linux"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_runtime::{VlessInboundRuntime, VlessOutboundRuntime};
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};
use weneed_vless_wire::{Address, Destination};

const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PROCESS_START_TIMEOUT: Duration = Duration::from_secs(20);
const PROCESS_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const WORKER_TIMEOUT: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(10);
const TARGET_READY: &[u8] = b"!";
const RUST_TO_GO_PAYLOADS: [&[u8]; 2] = [
    b"rust-client-xray-server-session-one",
    b"rust-client-xray-server-session-two",
];
const GO_TO_RUST_PAYLOADS: [&[u8]; 2] = [
    b"xray-client-rust-server-session-one",
    b"xray-client-rust-server-session-two",
];

struct ManagedXray {
    child: Child,
    log_path: PathBuf,
    secret: String,
    public: String,
    reaped: bool,
}

impl ManagedXray {
    fn spawn(
        binary: &Path,
        config: &Path,
        log_path: PathBuf,
        secret: &str,
        public: &str,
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
        configure_child_process(&mut command);
        let child = command
            .spawn()
            .map_err(|error| format!("starting Xray peer process: {error}"))?;
        Ok(Self {
            child,
            log_path,
            secret: secret.to_owned(),
            public: public.to_owned(),
            reaped: false,
        })
    }

    fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let status = self.child.try_wait().map_err(display_error)?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    fn wait_until_listening(&mut self, address: SocketAddr) -> Result<(), String> {
        let deadline = Instant::now() + PROCESS_START_TIMEOUT;
        loop {
            if let Some(status) = self.try_status()? {
                return Err(format!(
                    "Xray exited before listening ({status}); log={}",
                    self.log_tail()
                ));
            }
            match TcpListener::bind(address) {
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => return Ok(()),
                Ok(listener) => drop(listener),
                Err(error) => {
                    return Err(format!("probing Xray listener ownership: {error}"));
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "Xray did not bind its listener in time; log={}",
                    self.log_tail()
                ));
            }
            thread::sleep(POLL);
        }
    }

    fn terminate(&mut self) -> Result<ExitStatus, String> {
        if let Some(status) = self.try_status()? {
            return Ok(status);
        }
        self.child.kill().map_err(display_error)?;
        let deadline = Instant::now() + PROCESS_EXIT_TIMEOUT;
        loop {
            if let Some(status) = self.try_status()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err("Xray process did not exit after termination".to_owned());
            }
            thread::sleep(POLL);
        }
    }

    fn log_tail(&self) -> String {
        let mut text = fs::read_to_string(&self.log_path).unwrap_or_default();
        if text.len() > 4096 {
            text = text.split_off(text.len() - 4096);
        }
        redact(&text, &self.secret, &self.public)
    }
}

impl Drop for ManagedXray {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        let _ = self.child.kill();
        let deadline = Instant::now() + PROCESS_EXIT_TIMEOUT;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.reaped = true;
                    return;
                }
                Ok(None) => thread::sleep(POLL),
                Err(_) => return,
            }
        }
    }
}

#[test]
#[ignore = "requires Xray peer binary via XRAY_BIN"]
fn xray_bidirectional_random_0rtt_process_interop() {
    if let Err(error) = run_process_interop() {
        panic!("Xray VLESS encryption process interop failed: {error}");
    }
}

fn run_process_interop() -> Result<(), String> {
    let (binary, binary_sha256) = xray_binary()?;
    let artifact_dir = artifact_dir();
    fs::create_dir_all(&artifact_dir).map_err(display_error)?;

    let secret_bytes = [0x41_u8; X25519_KEY_LEN];
    let public_bytes = x25519_public_key(&secret_bytes)
        .map_err(|_| "deriving the process-test X25519 public key".to_owned())?;
    let secret = base64url_no_pad(&secret_bytes);
    let public = base64url_no_pad(&public_bytes);

    let rust_to_go = run_rust_client_to_go_server(&binary, &artifact_dir, &secret, &public)?;
    let go_to_rust = run_go_client_to_rust_server(&binary, &artifact_dir, &secret, &public)?;

    let evidence = format!(
        concat!(
            "binary_sha256={}\n",
            "suite=mlkem768x25519plus.random.0rtt\n",
            "rust_client_to_xray_server_sessions=2\n",
            "rust_client_to_xray_server_config_redacted_sha256={}\n",
            "xray_client_to_rust_server_sessions=2\n",
            "xray_client_to_rust_server_config_redacted_sha256={}\n",
            "result=pass\n"
        ),
        binary_sha256, rust_to_go, go_to_rust
    );
    fs::write(artifact_dir.join("evidence.txt"), &evidence).map_err(display_error)?;
    println!("{}", evidence.trim_end());
    Ok(())
}

fn run_rust_client_to_go_server(
    binary: &Path,
    artifact_dir: &Path,
    secret: &str,
    public: &str,
) -> Result<String, String> {
    let go_server = reserve_local_address()?;
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    target.set_nonblocking(true).map_err(display_error)?;
    let target_address = target.local_addr().map_err(display_error)?;
    let (target_worker, target_stage) = spawn_echo_target(target, RUST_TO_GO_PAYLOADS);

    let config = go_server_config(go_server, secret);
    let config_path = artifact_dir.join("rust-client-to-go-server.json");
    fs::write(&config_path, &config).map_err(display_error)?;
    let config_hash = redacted_config_sha256(&config, secret, public);
    let mut process = ManagedXray::spawn(
        binary,
        &config_path,
        artifact_dir.join("rust-client-to-go-server.log"),
        secret,
        public,
    )?;
    process.wait_until_listening(go_server)?;

    let outbound_core = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"socks","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"proxy","protocol":"vless","server":{{"address":"127.0.0.1","port":{}}},"settings":{{"uuid":"{VLESS_UUID}","encryption":{{"scheme":"mlkem768x25519plus","mode":"random","rtt":"0rtt","publicKeys":["{public}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}}}}}],"route":{{"final":"proxy"}}}}"#,
        go_server.port()
    ))
    .map_err(|error| format!("building redacted Rust outbound plan: {error}"))?;
    let OutboundProtocolPlan::Vless(outbound_plan) = outbound_core.outbounds()[0].protocol() else {
        return Err("expected VLESS outbound plan".to_owned());
    };
    let outbound = VlessOutboundRuntime::from_plan(outbound_plan)
        .map_err(|error| format!("building Rust outbound runtime: {error}"))?;
    let destination = Destination {
        port: target_address.port(),
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
    };

    for payload in RUST_TO_GO_PAYLOADS {
        let socket = configured_stream(go_server)?;
        let mut pending = outbound
            .send_request(socket, destination.clone())
            .map_err(|error| format!("Rust client encryption/request handshake: {error}"))?;
        pending.write_all(payload).map_err(display_error)?;
        pending.flush().map_err(display_error)?;
        let mut session = pending.read_response().map_err(|error| {
            format!(
                "Rust client encrypted VLESS response: {error}; target_stage={}",
                target_stage.load(Ordering::Acquire)
            )
        })?;
        let mut ready = [0_u8; TARGET_READY.len()];
        session.read_exact(&mut ready).map_err(display_error)?;
        if ready != TARGET_READY {
            return Err("Rust-to-Xray target readiness marker mismatch".to_owned());
        }
        let mut echoed = vec![0_u8; payload.len()];
        session.read_exact(&mut echoed).map_err(display_error)?;
        if echoed.as_slice() != payload {
            return Err("Rust-to-Xray echo payload mismatch".to_owned());
        }
    }

    join_worker(target_worker, "Rust-to-Xray echo target")?;
    let _ = process.terminate()?;
    Ok(config_hash)
}

fn run_go_client_to_rust_server(
    binary: &Path,
    artifact_dir: &Path,
    secret: &str,
    public: &str,
) -> Result<String, String> {
    let rust_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    rust_listener.set_nonblocking(true).map_err(display_error)?;
    let rust_server = rust_listener.local_addr().map_err(display_error)?;
    let go_client = reserve_local_address()?;

    let inbound_core = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"server","protocol":"vless","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"users":[{{"uuid":"{VLESS_UUID}"}}],"decryption":{{"scheme":"mlkem768x25519plus","mode":"random","ticketSecs":60,"privateKeys":["{secret}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#,
        rust_server.port()
    ))
    .map_err(|error| format!("building redacted Rust inbound plan: {error}"))?;
    let inbound_plan = inbound_core.inbounds()[0]
        .vless()
        .ok_or_else(|| "expected VLESS inbound plan".to_owned())?;
    let inbound = VlessInboundRuntime::from_plan(inbound_plan)
        .map_err(|error| format!("building Rust inbound runtime: {error}"))?;
    let RustServerWorker {
        worker: rust_worker,
        stage: rust_stage,
        error: rust_error,
    } = spawn_rust_server(rust_listener, inbound);

    let config = go_client_config(go_client, rust_server, public);
    let config_path = artifact_dir.join("go-client-to-rust-server.json");
    fs::write(&config_path, &config).map_err(display_error)?;
    let config_hash = redacted_config_sha256(&config, secret, public);
    let mut process = ManagedXray::spawn(
        binary,
        &config_path,
        artifact_dir.join("go-client-to-rust-server.log"),
        secret,
        public,
    )?;
    process.wait_until_listening(go_client)?;

    for payload in GO_TO_RUST_PAYLOADS {
        let mut socket = configured_stream(go_client)?;
        socket.write_all(payload).map_err(display_error)?;
        socket.flush().map_err(display_error)?;
        let mut echoed = vec![0_u8; payload.len()];
        socket.read_exact(&mut echoed).map_err(|error| {
            format!(
                "reading Xray-to-Rust echo: {error}; rust_stage={}; rust_error={}",
                rust_stage.load(Ordering::Acquire),
                rust_error
                    .lock()
                    .map_or_else(|_| "<state-poisoned>".to_owned(), |error| error.clone())
            )
        })?;
        if echoed.as_slice() != payload {
            return Err("Xray-to-Rust echo payload mismatch".to_owned());
        }
    }

    join_worker(rust_worker, "Xray-to-Rust encrypted server")?;
    let _ = process.terminate()?;
    Ok(config_hash)
}

fn spawn_echo_target(
    listener: TcpListener,
    payloads: [&'static [u8]; 2],
) -> (JoinHandle<Result<(), String>>, Arc<AtomicUsize>) {
    let stage = Arc::new(AtomicUsize::new(0));
    let worker_stage = Arc::clone(&stage);
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + WORKER_TIMEOUT;
        for (index, expected) in payloads.into_iter().enumerate() {
            let base = index * 10;
            let mut socket = accept_before(&listener, deadline)?;
            worker_stage.store(base + 1, Ordering::Release);
            configure_existing_stream(&socket)?;
            socket.write_all(TARGET_READY).map_err(display_error)?;
            socket.flush().map_err(display_error)?;
            worker_stage.store(base + 2, Ordering::Release);
            let mut actual = vec![0_u8; expected.len()];
            socket.read_exact(&mut actual).map_err(display_error)?;
            worker_stage.store(base + 3, Ordering::Release);
            if actual.as_slice() != expected {
                return Err("process interop target received an unexpected payload".to_owned());
            }
            socket.write_all(expected).map_err(display_error)?;
            socket.flush().map_err(display_error)?;
            worker_stage.store(base + 4, Ordering::Release);
        }
        Ok(())
    });
    (worker, stage)
}

struct RustServerWorker {
    worker: JoinHandle<Result<(), String>>,
    stage: Arc<AtomicUsize>,
    error: Arc<Mutex<String>>,
}

fn spawn_rust_server(listener: TcpListener, inbound: VlessInboundRuntime) -> RustServerWorker {
    let stage = Arc::new(AtomicUsize::new(0));
    let worker_stage = Arc::clone(&stage);
    let error = Arc::new(Mutex::new("none".to_owned()));
    let worker_error = Arc::clone(&error);
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + WORKER_TIMEOUT;
        let mut successful = 0;
        while successful < GO_TO_RUST_PAYLOADS.len() {
            let base = successful * 10;
            let socket = accept_before(&listener, deadline)?;
            worker_stage.store(base + 1, Ordering::Release);
            configure_existing_stream(&socket)?;
            let accepted = match inbound.accept(socket) {
                Ok(accepted) => {
                    worker_stage.store(base + 2, Ordering::Release);
                    accepted
                }
                Err(error) => {
                    if let Ok(mut last_error) = worker_error.lock() {
                        *last_error = error.to_string();
                    }
                    worker_stage.store(base + 9, Ordering::Release);
                    continue;
                }
            };
            let expected_destination = Destination {
                port: 443,
                address: Address::Domain("interop.invalid".to_owned()),
            };
            if accepted.request().destination() != Some(&expected_destination) {
                return Err("Xray client emitted an unexpected VLESS destination".to_owned());
            }
            let mut session = accepted
                .send_response()
                .map_err(|error| format!("Rust encrypted VLESS response: {error}"))?;
            worker_stage.store(base + 3, Ordering::Release);
            let expected = GO_TO_RUST_PAYLOADS[successful];
            let mut actual = vec![0_u8; expected.len()];
            if session.read_exact(&mut actual).is_err() {
                worker_stage.store(base + 8, Ordering::Release);
                continue;
            }
            worker_stage.store(base + 4, Ordering::Release);
            if actual.as_slice() != expected {
                return Err("Rust encrypted server received an unexpected payload".to_owned());
            }
            session.write_all(expected).map_err(display_error)?;
            session.flush().map_err(display_error)?;
            worker_stage.store(base + 5, Ordering::Release);
            successful += 1;
        }
        Ok(())
    });
    RustServerWorker {
        worker,
        stage,
        error,
    }
}

fn accept_before(listener: &TcpListener, deadline: Instant) -> Result<TcpStream, String> {
    loop {
        match listener.accept() {
            Ok((socket, _)) => return Ok(socket),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("timed out waiting for a process interop connection".to_owned());
                }
                thread::sleep(POLL);
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn configured_stream(address: SocketAddr) -> Result<TcpStream, String> {
    let socket = TcpStream::connect_timeout(&address, IO_TIMEOUT).map_err(display_error)?;
    configure_existing_stream(&socket)?;
    Ok(socket)
}

fn configure_existing_stream(socket: &TcpStream) -> Result<(), String> {
    socket.set_nonblocking(false).map_err(display_error)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket.set_nodelay(true).map_err(display_error)
}

fn join_worker(worker: JoinHandle<Result<(), String>>, label: &str) -> Result<(), String> {
    worker
        .join()
        .map_err(|_| format!("{label} worker panicked"))?
}

fn go_server_config(listener: SocketAddr, secret: &str) -> String {
    format!(
        r#"{{
            "log":{{"loglevel":"warning"}},
            "inbounds":[{{
                "listen":"{}","port":{},"protocol":"vless","tag":"encrypted-in",
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}"}}],
                    "decryption":"mlkem768x25519plus.random.60s.100-35-35.{secret}"
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom","tag":"direct",
                "settings":{{"finalRules":[{{"action":"allow"}}]}}
            }}]
        }}"#,
        listener.ip(),
        listener.port()
    )
}

fn go_client_config(listener: SocketAddr, server: SocketAddr, public: &str) -> String {
    format!(
        r#"{{
            "log":{{"loglevel":"warning"}},
            "inbounds":[{{
                "listen":"{}","port":{},"protocol":"dokodemo-door","tag":"local",
                "settings":{{"address":"interop.invalid","port":443,"network":"tcp"}}
            }}],
            "outbounds":[{{
                "protocol":"vless","tag":"encrypted-out",
                "settings":{{
                    "address":"{}","port":{},"id":"{VLESS_UUID}",
                    "encryption":"mlkem768x25519plus.random.0rtt.100-35-35.{public}"
                }}
            }}]
        }}"#,
        listener.ip(),
        listener.port(),
        server.ip(),
        server.port()
    )
}

fn interop_base_dir() -> PathBuf {
    std::env::var_os("WENEED_INTEROP_DIR").map_or_else(
        || std::env::temp_dir().join("weneed-interop"),
        PathBuf::from,
    )
}

fn xray_binary() -> Result<(PathBuf, String), String> {
    let path = std::env::var_os("XRAY_BIN").map_or_else(default_xray_binary, PathBuf::from);
    let bytes = fs::read(&path).map_err(|error| {
        format!(
            "reading Xray peer binary {} (set XRAY_BIN to the Xray executable): {error}",
            path.display()
        )
    })?;
    let actual = hex_encode(digest(&SHA256, &bytes).as_ref());
    Ok((path, actual))
}

#[cfg(windows)]
fn default_xray_binary() -> PathBuf {
    interop_base_dir().join("bin").join("xray.exe")
}

#[cfg(target_os = "linux")]
fn default_xray_binary() -> PathBuf {
    interop_base_dir().join("bin").join("xray")
}

fn configure_child_process(command: &mut Command) {
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    #[cfg(target_os = "linux")]
    let _ = command;
}

fn artifact_dir() -> PathBuf {
    interop_base_dir()
        .join("vless-encryption-process")
        .join(format!("{}-{}", unix_millis(), std::process::id()))
}

fn reserve_local_address() -> Result<SocketAddr, String> {
    let listener = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    listener.local_addr().map_err(display_error)
}

fn create_log(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(display_error)
}

fn redacted_config_sha256(config: &str, secret: &str, public: &str) -> String {
    let redacted = redact(config, secret, public);
    hex_encode(digest(&SHA256, redacted.as_bytes()).as_ref())
}

fn redact(input: &str, secret: &str, public: &str) -> String {
    input
        .replace(secret, "<redacted-test-secret-key>")
        .replace(public, "<redacted-test-public-key>")
        .replace(VLESS_UUID, "<redacted-test-id>")
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        }
    }
    output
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

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}
