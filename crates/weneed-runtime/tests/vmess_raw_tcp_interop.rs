#![cfg(windows)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real local `VMess` TCP interoperability through the production Core/SOCKS path.
//!
//! Disabled by default. Set `VMESS_INTEROP=1` to run all registered peers and
//! ciphers. Every case uses fresh loopback ports and persists its complete
//! configuration, raw peer log, application evidence, and Core report.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstanceBuilder, CoreNativeRawSocksSessionRecord,
    CoreRunReport, CoreSocksExecutionMode, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    VlessRawBodyMode, VlessRawUploadEnd,
};

const UUID: &str = "c4f1f1c1-45f9-4cd1-b19c-b4e68dbab171";
const PAYLOAD_LEN: usize = 100_000;
const FIRST_PACKET_LEN: usize = 16 * 1024;
const CIPHERS: [&str; 3] = ["aes-128-gcm", "chacha20-poly1305", "auto"];
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const PROCESS_TIMEOUT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(20);

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn payload() -> Vec<u8> {
    (0..PAYLOAD_LEN)
        .map(|index| u8::try_from(index.wrapping_mul(197).wrapping_add(41) & 0xff).unwrap())
        .collect()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("independent VMess workspace root")
        .to_path_buf()
}

fn save_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value).map_err(display_error)?;
    text.push('\n');
    fs::write(path, text).map_err(display_error)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerKind {
    Xray,
    V2fly,
    SingBox,
    Mihomo,
}

impl PeerKind {
    const ALL: [Self; 4] = [Self::Xray, Self::V2fly, Self::SingBox, Self::Mihomo];

    const fn label(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::V2fly => "v2fly",
            Self::SingBox => "sing-box",
            Self::Mihomo => "mihomo",
        }
    }

    const fn expected_version(self) -> &'static str {
        match self {
            Self::Xray => "26.6.27",
            Self::V2fly => "5.53.0",
            Self::SingBox => "1.14.4",
            Self::Mihomo => "1.19.34",
        }
    }

    fn binary(self, _root: &Path) -> PathBuf {
        let (env_key, default_bin) = match self {
            Self::Xray => ("WENEED_XRAY_BIN", "xray"),
            Self::V2fly => ("WENEED_V2FLY_BIN", "v2ray"),
            Self::SingBox => ("WENEED_SING_BOX_BIN", "sing-box"),
            Self::Mihomo => ("WENEED_MIHOMO_BIN", "mihomo"),
        };
        std::env::var_os(env_key).map_or_else(|| PathBuf::from(default_bin), PathBuf::from)
    }

    fn version_output(self, root: &Path) -> Result<String, String> {
        let binary = self.binary(root);
        let mut command = Command::new(&binary);
        if self == Self::Mihomo {
            command.arg("-v");
        } else {
            command.arg("version");
        }
        let output = command.output().map_err(display_error)?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !output.status.success() || !text.contains(self.expected_version()) {
            return Err(format!(
                "{} version mismatch (expected {}): {text}",
                self.label(),
                self.expected_version()
            ));
        }
        Ok(text)
    }

    fn write_config(self, address: SocketAddr, case_dir: &Path) -> Result<PathBuf, String> {
        let port = address.port();
        match self {
            Self::Xray | Self::V2fly => {
                let path = case_dir.join("server.json");
                let config = json!({
                    "log": {"loglevel": "debug"},
                    "inbounds": [{
                        "tag": "vmess-local",
                        "listen": "127.0.0.1",
                        "port": port,
                        "protocol": "vmess",
                        "settings": {"clients": [{"id": UUID, "alterId": 0}]},
                        "streamSettings": {
                            "network": "tcp",
                            "security": "none",
                            "tcpSettings": {"header": {"type": "none"}}
                        }
                    }],
                    "outbounds": [{
                        "tag": "direct",
                        "protocol": "freedom",
                        "settings": {
                            "domainStrategy": "UseIP",
                            "finalRules": [{"action": "allow"}]
                        }
                    }]
                });
                save_json(&path, &config)?;
                Ok(path)
            }
            Self::SingBox => {
                let path = case_dir.join("server.json");
                let config = json!({
                    "log": {"level": "info", "timestamp": true},
                    "inbounds": [{
                        "type": "vmess",
                        "tag": "vmess-local",
                        "listen": "127.0.0.1",
                        "listen_port": port,
                        "users": [{"name": "test", "uuid": UUID, "alterId": 0}]
                    }],
                    "outbounds": [{"type": "direct", "tag": "direct"}]
                });
                save_json(&path, &config)?;
                Ok(path)
            }
            Self::Mihomo => {
                let path = case_dir.join("server.yaml");
                let config = format!(
                    "mode: rule\nlog-level: info\nlisteners:\n  - name: vmess-local\n    type: vmess\n    listen: 127.0.0.1\n    port: {port}\n    users:\n      - username: test\n        uuid: {UUID}\n        alterId: 0\nproxies: []\nrules:\n  - MATCH,DIRECT\n"
                );
                fs::write(&path, config).map_err(display_error)?;
                Ok(path)
            }
        }
    }

    fn command(self, root: &Path, config: &Path, case_dir: &Path) -> Command {
        let mut command = Command::new(self.binary(root));
        match self {
            Self::Xray | Self::V2fly => {
                command.arg("run").arg("-config").arg(config);
            }
            Self::SingBox => {
                command.arg("run").arg("-c").arg(config);
            }
            Self::Mihomo => {
                command.arg("-f").arg(config).arg("-d").arg(case_dir);
            }
        }
        command.current_dir(case_dir);
        command
    }
}

struct PeerProcess {
    child: Child,
    log: File,
    log_path: PathBuf,
    reaped: Option<ExitStatus>,
}

impl PeerProcess {
    fn spawn(
        peer: PeerKind,
        root: &Path,
        case_dir: &Path,
        address: SocketAddr,
    ) -> Result<Self, String> {
        let config = peer.write_config(address, case_dir)?;
        let log_path = case_dir.join("server.log");
        let log = File::create(&log_path).map_err(display_error)?;
        let stderr = log.try_clone().map_err(display_error)?;
        let mut command = peer.command(root, &config, case_dir);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().map_err(display_error)?))
            .stderr(Stdio::from(stderr));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(0x0800_0000);
        }
        let child = command.spawn().map_err(display_error)?;
        let mut process = Self {
            child,
            log,
            log_path,
            reaped: None,
        };
        process.wait_ready(address)?;
        Ok(process)
    }

    fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let status = self.child.try_wait().map_err(display_error)?;
        if let Some(status) = status {
            self.reaped = Some(status);
        }
        Ok(status)
    }

    fn wait_ready(&mut self, address: SocketAddr) -> Result<(), String> {
        let deadline = Instant::now() + PROCESS_TIMEOUT;
        loop {
            if let Some(status) = self.try_status()? {
                let log = fs::read_to_string(&self.log_path).unwrap_or_default();
                return Err(format!(
                    "peer exited before readiness ({status}): {}",
                    self.log_path.display()
                ) + &log);
            }
            if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "peer listener timeout: {}",
                    self.log_path.display()
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn terminate(&mut self) -> Result<ExitStatus, String> {
        if let Some(status) = self.reaped {
            return Ok(status);
        }
        if let Some(status) = self.try_status()? {
            self.log.flush().map_err(display_error)?;
            return Ok(status);
        }
        self.child.kill().map_err(display_error)?;
        let status = self.child.wait().map_err(display_error)?;
        self.reaped = Some(status);
        self.log.flush().map_err(display_error)?;
        Ok(status)
    }
}

impl Drop for PeerProcess {
    fn drop(&mut self) {
        if self.reaped.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = None;
        }
        let _ = self.log.flush();
    }
}

struct EchoTarget {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    client_upload_closed: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<Value, String>>>,
}

impl EchoTarget {
    fn spawn(case_dir: &Path, require_peer_eof: bool) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let client_upload_closed = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker_upload_closed = Arc::clone(&client_upload_closed);
        let path = case_dir.join("target.json");
        let worker = thread::spawn(move || {
            let report = run_echo_target(
                &listener,
                &worker_stop,
                &worker_upload_closed,
                require_peer_eof,
            );
            save_json(&path, &report)?;
            if report["valid"] == Value::Bool(true) {
                Ok(report)
            } else {
                Err(report["error"]
                    .as_str()
                    .unwrap_or("target failed")
                    .to_owned())
            }
        });
        Ok(Self {
            address,
            stop,
            client_upload_closed,
            worker: Some(worker),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn client_upload_closed(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.client_upload_closed)
    }

    fn join(&mut self) -> Result<Value, String> {
        self.worker
            .take()
            .ok_or_else(|| "target already joined".to_owned())?
            .join()
            .map_err(|_| "target worker panicked".to_owned())?
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(100));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for EchoTarget {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.stop_and_join();
        }
    }
}

fn run_echo_target(
    listener: &TcpListener,
    stop: &AtomicBool,
    client_upload_closed: &AtomicBool,
    require_peer_eof: bool,
) -> Value {
    let started = Instant::now();
    let deadline = started + IO_TIMEOUT;
    let mut accepted = false;
    let mut upload_bytes = 0usize;
    let mut download_bytes = 0usize;
    let mut upload_eof = false;
    let mut write_shutdown = false;
    let result = (|| -> Result<(), String> {
        listener.set_nonblocking(true).map_err(display_error)?;
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    accepted = true;
                    break socket;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop.load(Ordering::Acquire) {
                        return Err("target accept cancelled".to_owned());
                    }
                    if Instant::now() >= deadline {
                        return Err("target accept timeout".to_owned());
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(display_error(error)),
            }
        };
        socket.set_nonblocking(false).map_err(display_error)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(display_error)?;
        socket
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(display_error)?;
        let expected = payload();
        let mut buffer = [0u8; 16 * 1024];
        loop {
            if stop.load(Ordering::Acquire) {
                return Err("target exchange cancelled".to_owned());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "target exchange timeout after {upload_bytes} upload bytes and {download_bytes} download bytes"
                ));
            }
            match socket.read(&mut buffer) {
                Ok(0) => {
                    upload_eof = true;
                    if upload_bytes != PAYLOAD_LEN {
                        return Err(format!(
                            "upload EOF before exact payload: {upload_bytes} != {PAYLOAD_LEN}"
                        ));
                    }
                    socket.shutdown(Shutdown::Write).map_err(display_error)?;
                    write_shutdown = true;
                    return Ok(());
                }
                Ok(count) => {
                    if upload_bytes + count > PAYLOAD_LEN {
                        return Err("target received excess or replayed upload".to_owned());
                    }
                    if buffer[..count] != expected[upload_bytes..upload_bytes + count] {
                        return Err(format!("target payload mismatch at offset {upload_bytes}"));
                    }
                    socket.write_all(&buffer[..count]).map_err(display_error)?;
                    upload_bytes += count;
                    download_bytes += count;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(display_error(error)),
            }
            // Some peers do not propagate a VMess upload FIN to the target.
            // The client-side half-close is therefore an independent explicit
            // barrier; `upload_eof` below still records actual target EOF.
            if !require_peer_eof
                && upload_bytes == PAYLOAD_LEN
                && client_upload_closed.load(Ordering::Acquire)
            {
                socket.shutdown(Shutdown::Write).map_err(display_error)?;
                write_shutdown = true;
                return Ok(());
            }
        }
    })();
    json!({
        "valid": result.is_ok(),
        "error": result.as_ref().err(),
        "accepted": accepted,
        "upload_bytes": upload_bytes,
        "download_bytes": download_bytes,
        "require_peer_upload_eof": require_peer_eof,
        "peer_upload_eof_observed": upload_eof,
        "write_shutdown_after_client_upload_eof": write_shutdown,
        "elapsed_ms": started.elapsed().as_millis(),
    })
}

#[derive(Clone, Copy)]
enum TargetKind {
    Ipv4,
    Localhost,
}

impl TargetKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Localhost => "localhost-domain",
        }
    }

    const fn require_peer_eof(self) -> bool {
        matches!(self, Self::Localhost)
    }
}

fn read_socks_reply(socket: &mut TcpStream) -> Result<(), String> {
    let mut head = [0u8; 4];
    socket.read_exact(&mut head).map_err(display_error)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(format!("SOCKS CONNECT rejected: {head:?}"));
    }
    match head[3] {
        1 => {
            let mut tail = [0u8; 6];
            socket.read_exact(&mut tail).map_err(display_error)?;
        }
        3 => {
            let mut length = [0u8; 1];
            socket.read_exact(&mut length).map_err(display_error)?;
            let mut tail = vec![0u8; usize::from(length[0]) + 2];
            socket.read_exact(&mut tail).map_err(display_error)?;
        }
        4 => {
            let mut tail = [0u8; 18];
            socket.read_exact(&mut tail).map_err(display_error)?;
        }
        other => return Err(format!("invalid SOCKS reply address type {other}")),
    }
    Ok(())
}

fn socks_exchange(
    socks: SocketAddr,
    target: SocketAddr,
    target_kind: TargetKind,
    client_upload_closed: Arc<AtomicBool>,
) -> Result<Value, String> {
    let mut socket = TcpStream::connect_timeout(&socks, IO_TIMEOUT).map_err(display_error)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket.write_all(&[5, 1, 0]).map_err(display_error)?;
    let mut method = [0u8; 2];
    socket.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("SOCKS method rejected: {method:?}"));
    }

    let expected = payload();
    let mut request = vec![5, 1, 0];
    match target_kind {
        TargetKind::Ipv4 => {
            request.push(1);
            request.extend_from_slice(
                &target
                    .ip()
                    .to_string()
                    .parse::<Ipv4Addr>()
                    .map_err(display_error)?
                    .octets(),
            );
        }
        TargetKind::Localhost => {
            request.extend_from_slice(&[3, 9]);
            request.extend_from_slice(b"localhost");
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(&expected[..FIRST_PACKET_LEN]);
    socket.write_all(&request).map_err(display_error)?;
    read_socks_reply(&mut socket)?;

    let mut upload_socket = socket.try_clone().map_err(display_error)?;
    let upload = expected[FIRST_PACKET_LEN..].to_vec();
    let uploader = thread::spawn(move || -> Result<(), String> {
        upload_socket.write_all(&upload).map_err(display_error)?;
        upload_socket
            .shutdown(Shutdown::Write)
            .map_err(display_error)?;
        client_upload_closed.store(true, Ordering::Release);
        Ok(())
    });
    let mut actual = Vec::with_capacity(PAYLOAD_LEN);
    let read_result = socket.read_to_end(&mut actual).map_err(display_error);
    let upload_result = uploader
        .join()
        .map_err(|_| "upload worker panicked".to_owned())?;
    upload_result?;
    read_result?;
    if actual != expected {
        return Err(format!(
            "download mismatch: {} bytes != {PAYLOAD_LEN}",
            actual.len()
        ));
    }
    Ok(json!({
        "valid": true,
        "first_packet_bytes": FIRST_PACKET_LEN,
        "upload_bytes": FIRST_PACKET_LEN + (PAYLOAD_LEN - FIRST_PACKET_LEN),
        "download_bytes": actual.len(),
        "upload_shutdown_before_download_eof": true,
        "target": target_kind.label(),
    }))
}

fn core_policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), POLL).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), POLL).unwrap();
    let listener = SocksListenerPolicy::new(8, 16, POLL, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(12)).unwrap()
}

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "interop must not resolve through the Rust frontend",
        ))
    }
}

fn client_config(socks: SocketAddr, server: SocketAddr, security: &str) -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "listen": {"address": "127.0.0.1", "port": socks.port()},
            "protocol": "socks",
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "proxy",
            "protocol": "vmess",
            "server": {"address": "127.0.0.1", "port": server.port()},
            "settings": {
                "uuid": UUID,
                "cipher": security
            },
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "route": {"final": "proxy"}
    })
}

fn validate_core(
    report: &CoreRunReport,
    records: &[CoreNativeRawSocksSessionRecord],
) -> Result<(), String> {
    if report.socks_execution_mode() != CoreSocksExecutionMode::NativeVlessRawExperimental {
        return Err(format!("VMess terminal report did not use the native frontend: {report:?}"));
    }
    if !report.is_clean() {
        return Err(format!("Core report is not clean: {report:?}"));
    }
    let raw = report
        .native_raw_socks()
        .ok_or_else(|| "native raw report missing".to_owned())?;
    if !raw.clean || !raw.resource_cleanup_clean || raw.dispatcher.established() != 1 {
        return Err(format!("native raw terminal predicate failed: {raw:?}"));
    }
    if report.platform().connects_completed() != 1 {
        return Err(format!("unexpected physical connect count: {report:?}"));
    }
    let [record] = records else {
        return Err(format!(
            "expected one native session, got {}",
            records.len()
        ));
    };
    let pipeline = record.report.counters.pipeline_bytes;
    if pipeline == 0
        || pipeline > FIRST_PACKET_LEN
        || record.report.counters.pipeline_committed != pipeline
    {
        return Err(format!(
            "first packet was not committed exactly once: {record:?}"
        ));
    }
    if record.report.io.body_mode != Some(VlessRawBodyMode::Vmess)
        || record.report.io.response_validated_at.is_none()
        || record.report.io.payload_write_accepted_bytes != PAYLOAD_LEN as u64
        || record.report.io.payload_read_bytes != PAYLOAD_LEN as u64
        || !matches!(
            record.report.upload_end,
            Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
        )
    {
        return Err(format!("VMess session evidence mismatch: {record:?}"));
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "one fully evidenced real process case"
)]
fn run_case(root: &Path, peer: PeerKind, security: &str, target_kind: TargetKind) -> Value {
    let name = format!("{}-{}-{}", peer.label(), security, target_kind.label());
    let case_dir = root.join(&name);
    if let Err(error) = fs::create_dir(&case_dir) {
        return json!({"case": name, "valid": false, "error": display_error(error)});
    }
    let outcome = (|| -> Result<Value, String> {
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
        let server_address = reservation.local_addr().map_err(display_error)?;
        drop(reservation);
        let mut server = PeerProcess::spawn(peer, &workspace_root(), &case_dir, server_address)?;
        let operation = (|| -> Result<Value, String> {
            let mut target = EchoTarget::spawn(&case_dir, target_kind.require_peer_eof())?;
            let socks_reservation =
                weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
            let socks_address = socks_reservation.local_addr().map_err(display_error)?;
            let config = client_config(socks_address, server_address, security);
            save_json(&case_dir.join("client.json"), &config)?;
            let plan = parse_native_config_json(&config.to_string()).map_err(display_error)?;
            let platform = PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VmessRawTcp),
            );
            let prepared = CoreInstanceBuilder::new(
                plan,
                NeverResolver,
                FirstAddress,
                platform,
                core_policy(),
            )
            .prepare()
            .map_err(display_error)?;
            let selected = prepared.status().socks_execution_mode();
            if selected != CoreSocksExecutionMode::NativeVlessRawExperimental {
                return Err(format!("unexpected default VMess frontend: {selected:?}"));
            }
            drop(socks_reservation);
            let core = prepared.start().map_err(display_error)?;
            let control = core.control();
            let exchange = socks_exchange(
                core.listener_addrs()[0],
                target.address(),
                target_kind,
                target.client_upload_closed(),
            );
            let exchange_document = match &exchange {
                Ok(value) => value.clone(),
                Err(error) => json!({"valid": false, "error": error}),
            };
            save_json(&case_dir.join("exchange.json"), &exchange_document)?;
            let target_result = target.join();
            let core_result = core.shutdown().map_err(display_error);
            let records = control.drain_native_raw_socks_sessions();
            let core_document = match &core_result {
                Ok(report) => json!({
                    "selected_mode": format!("{selected:?}"),
                    "terminal_mode": format!("{:?}", report.socks_execution_mode()),
                    "clean": report.is_clean(),
                    "native_clean": report.native_raw_socks().map(|raw| raw.clean),
                    "resource_cleanup_clean": report.native_raw_socks().map(|raw| raw.resource_cleanup_clean),
                    "report": format!("{report:?}"),
                    "records": format!("{records:?}"),
                }),
                Err(error) => json!({"shutdown_error": error}),
            };
            save_json(&case_dir.join("core.json"), &core_document)?;

            let mut failures = Vec::new();
            if let Err(error) = exchange {
                failures.push(format!("SOCKS exchange: {error}"));
            }
            if let Err(error) = target_result {
                failures.push(format!("target: {error}"));
            }
            match core_result {
                Ok(report) => {
                    if let Err(error) = validate_core(&report, &records) {
                        failures.push(error);
                    }
                }
                Err(error) => failures.push(format!("Core shutdown: {error}")),
            }
            if !failures.is_empty() {
                return Err(failures.join("; "));
            }
            Ok(json!({
                "case": name,
                "peer": peer.label(),
                "security": security,
                "target": target_kind.label(),
                "selected_mode": format!("{selected:?}"),
                "payload_bytes_each_direction": PAYLOAD_LEN,
                "first_packet_bytes": FIRST_PACKET_LEN,
                "upload_eof_before_download_complete": true,
            }))
        })();
        let termination = server.terminate();
        let mut value = match operation {
            Ok(value) => value,
            Err(error) => json!({"case": name, "valid": false, "error": error}),
        };
        match termination {
            Ok(status) => {
                value["server_exit_code"] = json!(status.code());
                value["server_controlled_stop"] = json!(true);
            }
            Err(error) => {
                value["valid"] = json!(false);
                value["server_stop_error"] = json!(error);
            }
        }
        Ok(value)
    })();
    let mut result = match outcome {
        Ok(value) => value,
        Err(error) => json!({"case": name, "valid": false, "error": error}),
    };
    if result.get("valid").is_none() {
        result["valid"] = json!(true);
    }
    result["case_directory"] = json!(case_dir.display().to_string());
    result["peer"] = json!(peer.label());
    result["security"] = json!(security);
    result["target"] = json!(target_kind.label());
    let _ = save_json(&case_dir.join("result.json"), &result);
    result
}

fn verify_versions(root: &Path) -> Result<Value, String> {
    let mut versions = serde_json::Map::new();
    for peer in PeerKind::ALL {
        let output = peer.version_output(root)?;
        versions.insert(
            peer.label().to_owned(),
            json!({
                "binary": peer.binary(root).display().to_string(),
                "expected": peer.expected_version(),
                "output": output,
            }),
        );
    }
    Ok(Value::Object(versions))
}

fn run_all() -> Result<(), String> {
    let workspace = workspace_root();
    let evidence = workspace.join("delivery/evidence/rust-tcp");
    if evidence.exists() {
        fs::remove_dir_all(&evidence).map_err(display_error)?;
    }
    fs::create_dir_all(&evidence).map_err(display_error)?;
    let versions = verify_versions(&workspace)?;
    save_json(&evidence.join("versions.json"), &versions)?;

    let mut results = Vec::new();
    for peer in PeerKind::ALL {
        for security in CIPHERS {
            let result = run_case(&evidence, peer, security, TargetKind::Ipv4);
            println!(
                "{} {} {} ipv4: {}",
                if result["valid"] == Value::Bool(true) {
                    "PASS"
                } else {
                    "FAIL"
                },
                peer.label(),
                security,
                result["error"]
                    .as_str()
                    .unwrap_or("exact 100KB duplex + first packet + upload EOF")
            );
            results.push(result);
            save_json(
                &evidence.join("summary.json"),
                &json!({"valid": results.iter().all(|item| item["valid"] == Value::Bool(true)), "cases": &results}),
            )?;
        }
    }
    let domain = run_case(
        &evidence,
        PeerKind::Xray,
        "aes-128-gcm",
        TargetKind::Localhost,
    );
    println!(
        "{} xray aes-128-gcm localhost: {}",
        if domain["valid"] == Value::Bool(true) {
            "PASS"
        } else {
            "FAIL"
        },
        domain["error"].as_str().unwrap_or("domain target accepted")
    );
    results.push(domain);
    let failures = results
        .iter()
        .filter(|item| item["valid"] != Value::Bool(true))
        .count();
    save_json(
        &evidence.join("summary.json"),
        &json!({
            "valid": failures == 0,
            "case_count": results.len(),
            "failure_count": failures,
            "cases": results,
        }),
    )?;
    if failures != 0 {
        return Err(format!(
            "{failures} VMess TCP interop cases failed; see {}",
            evidence.join("summary.json").display()
        ));
    }
    Ok(())
}

#[test]
fn vmess_native_tcp_interop() {
    if std::env::var("VMESS_INTEROP").as_deref() != Ok("1") {
        eprintln!("VMess TCP interop skipped; set VMESS_INTEROP=1 to enable");
        return;
    }
    run_all().unwrap_or_else(|error| panic!("{error}"));
}
