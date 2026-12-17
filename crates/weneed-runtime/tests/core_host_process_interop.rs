#![cfg(any(windows, target_os = "linux"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


#[cfg(feature = "transport-xhttp")]
#[path = "core_host_process_interop/native_socks.rs"]
mod native_socks;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server::{
    RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy,
};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use weneed_config_adapter::{RealityPlan, StreamSecurityPlan, parse_native_config_json};
use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError,
    ResolveQuery, Resolver,
};
#[cfg(feature = "transport-xhttp")]
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, CoreRunReport,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_protocols::XhttpVlessApplicationTermination;
use weneed_runtime::{
    H1CodecLimits, RealityClientConnector, RealityClientDeadlinePolicy, VlessTcpService,
};
use weneed_xhttp::{
    H1ServerPolicy, H1ServerTimeouts, XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointReport,
    XhttpH1PacketServerEndpoint,
};
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};

const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
#[cfg(feature = "transport-xhttp")]
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_PRIVATE_KEY_BYTES: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const REALITY_SHORT_ID: &str = "1020304050607080";
const REALITY_SHORT_ID_BYTES: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const SERVER_NAME: &str = "www.microsoft.com";
const REALITY_PUBLIC_KEY: &str = "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY";
const VLESS_ENCRYPTION_SECRET_BYTES: [u8; X25519_KEY_LEN] = [0x41; X25519_KEY_LEN];
const MLDSA65_SEED_BYTES: [u8; 32] = [0x4d; 32];
const POLL: Duration = Duration::from_millis(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PROCESS_START_TIMEOUT: Duration = Duration::from_secs(20);
const PROCESS_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const OBSERVATION_IO_POLL: Duration = Duration::from_millis(100);
const MAX_OBSERVATION_CONNECTIONS: usize = 32;
// Legacy stream-down occupies one H1 connection while packet-up needs another.
const H1_XMUX_CONNECTIONS: usize = 2;
#[derive(Clone, Copy, Debug)]
enum PeerKind {
    Xray,
}

impl PeerKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Xray => "xray",
        }
    }

    #[cfg(windows)]
    const fn binary_name(self) -> &'static str {
        match self {
            Self::Xray => "xray.exe",
        }
    }

    #[cfg(target_os = "linux")]
    const fn binary_name(self) -> &'static str {
        match self {
            Self::Xray => "xray",
        }
    }

    const fn env_name(self) -> &'static str {
        match self {
            Self::Xray => "XRAY_BIN",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum H1InteropSecurity {
    Plain,
    Tls,
    Reality,
}

impl H1InteropSecurity {
    #[cfg(feature = "transport-xhttp")]
    const RUST_CLIENT_CASES: [Self; 3] = [Self::Plain, Self::Tls, Self::Reality];
    const GO_CLIENT_CASES: [Self; 2] = [Self::Plain, Self::Tls];

    const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Tls => "tls",
            Self::Reality => "reality",
        }
    }
}

const H1_INTEROP_ENCRYPTION_CASES: [bool; 2] = [false, true];

const fn h1_encryption_label(encrypted: bool) -> &'static str {
    if encrypted { "on" } else { "none" }
}

const H1_INTEROP_UPLINK: &[u8] = b"h1-process-uplink";
const H1_INTEROP_READY: &[u8] = b"h1-ready";
const H1_INTEROP_DOWNLINK: &[u8] = b"h1-process-downlink";

#[derive(Clone, Copy)]
struct StreamingCase {
    name: &'static str,
    peer: PeerKind,
    flow: &'static str,
    mode: &'static str,
    encrypted: bool,
    mldsa65: bool,
}

#[cfg(feature = "transport-xhttp")]
const STREAMING_CASES: [StreamingCase; 2] = [
    StreamingCase {
        name: "xray-plain-stream-up",
        peer: PeerKind::Xray,
        flow: "",
        mode: "stream-up",
        encrypted: false,
        mldsa65: false,
    },
    StreamingCase {
        name: "xray-plain-stream-up-alt",
        peer: PeerKind::Xray,
        flow: "",
        mode: "stream-up",
        encrypted: false,
        mldsa65: false,
    },
];

#[cfg(feature = "transport-xhttp")]
const XRAY_PACKET_CASE: StreamingCase = StreamingCase {
    name: "xray-plain-packet-up-downgrade",
    peer: PeerKind::Xray,
    flow: "",
    mode: "packet-up",
    encrypted: false,
    mldsa65: false,
};

const XRAY_MLDSA65_PACKET_CASE: StreamingCase = StreamingCase {
    name: "xray-mldsa65-packet-up-downgrade",
    peer: PeerKind::Xray,
    flow: "",
    mode: "packet-up",
    encrypted: false,
    mldsa65: true,
};

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "process interop uses literal addresses",
        ))
    }
}

struct H1ExactDialer {
    expected: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl Dialer for H1ExactDialer {
    type Connection = TcpStream;

    fn dial(&self, destination: &Destination) -> Result<Self::Connection, DialError> {
        if destination.network() != Network::Tcp
            || destination.host() != &Host::Ip(self.expected.ip())
            || destination.port() != self.expected.port()
        {
            return Err(DialError::new(format!(
                "unexpected H1 process target {destination:?}"
            )));
        }
        self.calls.fetch_add(1, Ordering::AcqRel);
        TcpStream::connect_timeout(&self.expected, IO_TIMEOUT)
            .map_err(|error| DialError::new(error.to_string()))
    }
}

struct ManagedXray {
    child: Child,
    log_path: PathBuf,
    record_path: PathBuf,
    argv: String,
    started_ms: u128,
    reaped: bool,
}

impl ManagedXray {
    fn spawn(
        binary: &Path,
        config: &Path,
        log_path: PathBuf,
        record_path: PathBuf,
        config_test: bool,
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
        if config_test {
            command.arg("-test");
        }
        configure_child_process(&mut command);
        let argv = format!(
            "{} run -format json -c {}{}",
            binary.display(),
            config.display(),
            if config_test { " -test" } else { "" }
        );
        let started_ms = unix_millis();
        let child = command
            .spawn()
            .map_err(|error| format!("spawning {}: {error}", binary.display()))?;
        let managed = Self {
            child,
            log_path,
            record_path,
            argv,
            started_ms,
            reaped: false,
        };
        managed.record("started", None)?;
        Ok(managed)
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let status = self.child.try_wait().map_err(display_error)?;
        if let Some(status) = status {
            self.reaped = true;
            self.record("exited", Some(status))?;
        }
        Ok(status)
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_status()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "process {} did not exit within {timeout:?}",
                    self.pid()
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
        self.wait_for_exit(PROCESS_EXIT_TIMEOUT)
    }

    fn log_tail(&self) -> String {
        let mut text = fs::read_to_string(&self.log_path).unwrap_or_default();
        if text.len() > 4096 {
            text = text.split_off(text.len() - 4096);
        }
        text.replace(REALITY_PRIVATE_KEY, "<redacted-test-key>")
            .replace(VLESS_UUID, "<redacted-test-id>")
    }

    fn record(&self, event: &str, status: Option<ExitStatus>) -> Result<(), String> {
        let mut record = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.record_path)
            .map_err(display_error)?;
        writeln!(
            record,
            "event={event}|pid={}|started_ms={}|observed_ms={}|exit_code={}|argv={}|stdout_stderr={}",
            self.pid(),
            self.started_ms,
            unix_millis(),
            status.and_then(|status| status.code()).map_or_else(
                || "running".to_owned(),
                |code| code.to_string()
            ),
            self.argv,
            self.log_path.display()
        )
        .map_err(display_error)
    }
}

fn configure_child_process(command: &mut Command) {
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    #[cfg(target_os = "linux")]
    let _ = command;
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
                Ok(Some(status)) => {
                    self.reaped = true;
                    let _ = self.record("drop-reaped", Some(status));
                    return;
                }
                Ok(None) => thread::sleep(POLL),
                Err(_) => return,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ObservationTargetReport {
    accepted: usize,
    tls_flights: usize,
    empty_connections: usize,
    cancelled_connections: usize,
    failed_connections: usize,
}

struct ObservationTarget {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    owner: Option<JoinHandle<Result<ObservationTargetReport, String>>>,
}

impl ObservationTarget {
    fn spawn(mldsa65_capacity: bool) -> Result<Self, String> {
        Self::spawn_with_alpn(mldsa65_capacity, false)
    }

    #[cfg(feature = "transport-xhttp")]
    fn spawn_http1() -> Result<Self, String> {
        Self::spawn_with_alpn(false, true)
    }

    fn spawn_with_alpn(mldsa65_capacity: bool, http1_only: bool) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let owner_stop = Arc::clone(&stop);
        let owner = thread::spawn(move || {
            run_observation_target(listener, &owner_stop, mldsa65_capacity, http1_only)
        });
        Ok(Self {
            address,
            stop,
            owner: Some(owner),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn shutdown(mut self) -> Result<ObservationTargetReport, String> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<ObservationTargetReport, String> {
        self.stop.store(true, Ordering::Release);
        let Some(owner) = self.owner.take() else {
            return Err("observation target owner was already joined".to_owned());
        };
        owner
            .join()
            .map_err(|_| "observation target owner panicked".to_owned())?
    }
}

impl Drop for ObservationTarget {
    fn drop(&mut self) {
        if self.owner.is_some() {
            let _ = self.stop_and_join();
        }
    }
}

#[cfg(feature = "transport-xhttp")]
struct TargetFixture {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

#[cfg(feature = "transport-xhttp")]
impl TargetFixture {
    fn spawn(
        expected_uplink: &'static [u8],
        initial_downlink: &'static [u8],
        downlink: &'static [u8],
    ) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            run_target_exchange(
                &listener,
                expected_uplink,
                initial_downlink,
                downlink,
                &worker_stop,
            )
        });
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn join(mut self) -> Result<io::Result<()>, String> {
        let Some(worker) = self.worker.take() else {
            return Err("application target worker was already joined".to_owned());
        };
        worker
            .join()
            .map_err(|_| "application target worker panicked".to_owned())
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, OBSERVATION_IO_POLL);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(feature = "transport-xhttp")]
impl Drop for TargetFixture {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.stop_and_join();
        }
    }
}

struct H1TargetFixture {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), String>>>,
}

impl H1TargetFixture {
    fn spawn() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || run_h1_target(&listener, &worker_stop));
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn join(mut self) -> Result<(), String> {
        let worker = self
            .worker
            .take()
            .ok_or_else(|| "H1 target owner was already joined".to_owned())?;
        worker
            .join()
            .map_err(|_| "H1 target owner panicked".to_owned())??;
        Ok(())
    }

    fn shutdown(mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, OBSERVATION_IO_POLL);
        let worker = self
            .worker
            .take()
            .ok_or_else(|| "H1 target owner was already joined".to_owned())?;
        worker
            .join()
            .map_err(|_| "H1 target owner panicked".to_owned())??;
        Ok(())
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, OBSERVATION_IO_POLL);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for H1TargetFixture {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.stop_and_join();
        }
    }
}

struct PlainProcessPeer {
    server_addr: SocketAddr,
    config_redacted_sha256: String,
    server: ManagedXray,
    observation: ObservationTarget,
}

struct PlainProcessPeerReport {
    pid: u32,
    status: ExitStatus,
    #[cfg(feature = "transport-xhttp")]
    log_tail: String,
    #[cfg(feature = "transport-xhttp")]
    observation: ObservationTargetReport,
    config_redacted_sha256: String,
}

#[cfg(feature = "transport-xhttp")]
struct H1ProcessPeer {
    server_addr: SocketAddr,
    config_redacted_sha256: String,
    server: ManagedXray,
    observation: Option<ObservationTarget>,
}

#[cfg(feature = "transport-xhttp")]
struct H1ProcessPeerReport {
    pid: u32,
    status: ExitStatus,
    log_tail: String,
    observation: Option<ObservationTargetReport>,
    config_redacted_sha256: String,
}

struct H1GoClient {
    socks_addr: SocketAddr,
    config_redacted_sha256: String,
    process: ManagedXray,
}

#[derive(Debug)]
struct H1GoClientReport {
    pid: u32,
    status: ExitStatus,
    log_tail: String,
    config_redacted_sha256: String,
}

#[cfg(feature = "transport-xhttp")]
impl H1ProcessPeer {
    fn spawn(peer: PeerKind, security: H1InteropSecurity, encrypted: bool) -> Result<Self, String> {
        let binary = peer_binary(peer)?;
        let case_name = format!(
            "h1-rust-client-to-{}-{}-encryption-{}",
            peer.label(),
            security.label(),
            h1_encryption_label(encrypted)
        );
        let case_dir = interop_root().join("runtime").join(case_name);
        fs::create_dir_all(&case_dir).map_err(display_error)?;
        let observation = if security == H1InteropSecurity::Reality {
            Some(ObservationTarget::spawn_http1()?)
        } else {
            None
        };
        let observation_addr = observation.as_ref().map(ObservationTarget::address);
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
        let server_addr = reservation.local_addr().map_err(display_error)?;
        let config_path = case_dir.join("server.json");
        let config = h1_go_server_json(security, encrypted, server_addr, observation_addr);
        let config_redacted_sha256 = redacted_config_sha256(&config);
        fs::write(&config_path, config).map_err(display_error)?;
        run_xray_config_preflight(&binary, &config_path, &case_dir, peer)?;
        drop(reservation);
        let mut server = ManagedXray::spawn(
            &binary,
            &config_path,
            case_dir.join("server.log"),
            case_dir.join("server-process.txt"),
            false,
        )?;
        wait_for_server_ready(server_addr, &mut server)?;
        Ok(Self {
            server_addr,
            config_redacted_sha256,
            server,
            observation,
        })
    }

    const fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    fn shutdown(mut self) -> Result<H1ProcessPeerReport, String> {
        let pid = self.server.pid();
        let status = self.server.terminate()?;
        let log_tail = self.server.log_tail();
        let observation = self
            .observation
            .take()
            .map(ObservationTarget::shutdown)
            .transpose()?;
        Ok(H1ProcessPeerReport {
            pid,
            status,
            log_tail,
            observation,
            config_redacted_sha256: self.config_redacted_sha256,
        })
    }
}

impl H1GoClient {
    fn spawn(
        peer: PeerKind,
        security: H1InteropSecurity,
        encrypted: bool,
        server_addr: SocketAddr,
    ) -> Result<Self, String> {
        if security == H1InteropSecurity::Reality {
            return Err("fixed Go clients cannot select H1 with Reality".to_owned());
        }
        let binary = peer_binary(peer)?;
        let case_name = format!(
            "h1-{}-{}-encryption-{}-client-to-rust",
            peer.label(),
            security.label(),
            h1_encryption_label(encrypted)
        );
        let case_dir = interop_root().join("runtime").join(case_name);
        fs::create_dir_all(&case_dir).map_err(display_error)?;
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
        let socks_addr = reservation.local_addr().map_err(display_error)?;
        let config_path = case_dir.join("client.json");
        let config = h1_go_client_json(security, encrypted, socks_addr, server_addr);
        let config_redacted_sha256 = redacted_config_sha256(&config);
        fs::write(&config_path, config).map_err(display_error)?;
        run_xray_config_preflight(&binary, &config_path, &case_dir, peer)?;
        drop(reservation);
        let mut process = ManagedXray::spawn(
            &binary,
            &config_path,
            case_dir.join("client.log"),
            case_dir.join("client-process.txt"),
            false,
        )?;
        wait_for_server_ready(socks_addr, &mut process)?;
        Ok(Self {
            socks_addr,
            config_redacted_sha256,
            process,
        })
    }

    const fn socks_addr(&self) -> SocketAddr {
        self.socks_addr
    }

    fn ensure_running(&mut self) -> Result<(), String> {
        if let Some(status) = self.process.try_status()? {
            return Err(format!(
                "Go H1 client exited {status}: {}",
                self.process.log_tail()
            ));
        }
        Ok(())
    }

    fn shutdown(mut self) -> Result<H1GoClientReport, String> {
        let pid = self.process.pid();
        let status = self.process.terminate()?;
        let log_tail = self.process.log_tail();
        Ok(H1GoClientReport {
            pid,
            status,
            log_tail,
            config_redacted_sha256: self.config_redacted_sha256,
        })
    }
}

impl PlainProcessPeer {
    fn spawn(case: StreamingCase) -> Result<Self, String> {
        if !case.flow.is_empty() {
            return Err("plain process peer cannot host a Vision case".to_owned());
        }
        let binary = peer_binary(case.peer)?;
        let case_dir = interop_root().join("runtime").join(case.name);
        fs::create_dir_all(&case_dir).map_err(display_error)?;
        let observation = ObservationTarget::spawn(case.mldsa65)?;
        let observation_addr = observation.address();
        let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
        let server_addr = reservation.local_addr().map_err(display_error)?;
        let config_path = case_dir.join("server.json");
        let config = server_json(case, server_addr, observation_addr, None);
        let config_redacted_sha256 = redacted_config_sha256(&config);
        fs::write(&config_path, config).map_err(display_error)?;
        run_xray_config_preflight(&binary, &config_path, &case_dir, case.peer)?;
        drop(reservation);
        let mut server = ManagedXray::spawn(
            &binary,
            &config_path,
            case_dir.join("server.log"),
            case_dir.join("server-process.txt"),
            false,
        )?;
        wait_for_server_ready(server_addr, &mut server)?;
        Ok(Self {
            server_addr,
            config_redacted_sha256,
            server,
            observation,
        })
    }

    const fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    fn shutdown(mut self) -> Result<PlainProcessPeerReport, String> {
        let pid = self.server.pid();
        let status = self.server.terminate()?;
        let observation = self.observation.shutdown()?;
        #[cfg(not(feature = "transport-xhttp"))]
        let _ = observation;
        Ok(PlainProcessPeerReport {
            pid,
            status,
            #[cfg(feature = "transport-xhttp")]
            log_tail: self.server.log_tail(),
            #[cfg(feature = "transport-xhttp")]
            observation,
            config_redacted_sha256: self.config_redacted_sha256,
        })
    }
}

#[cfg(feature = "transport-xhttp")]
#[test]
#[ignore = "requires Xray peer binary via XRAY_BIN"]
fn xray_streaming_plain_vision_process_matrix() {
    for case in STREAMING_CASES {
        if let Err(error) = run_streaming_case(case) {
            panic!("{} failed: {error}", case.name);
        }
    }
}

#[cfg(feature = "transport-xhttp")]
#[test]
#[ignore = "requires Xray peer binary via XRAY_BIN"]
fn xray_packet_up_safe_downgrade_process() {
    if let Err(error) = run_packet_downgrade_case(XRAY_PACKET_CASE) {
        panic!("{} failed: {error}", XRAY_PACKET_CASE.name);
    }
}

#[cfg(feature = "transport-xhttp")]
#[test]
#[ignore = "requires Xray peer binary with Reality ML-DSA-65 via XRAY_BIN"]
fn xray_mldsa65_packet_up_safe_downgrade_process() {
    if let Err(error) = run_packet_downgrade_case(XRAY_MLDSA65_PACKET_CASE) {
        panic!("{} failed: {error}", XRAY_MLDSA65_PACKET_CASE.name);
    }
}

#[cfg(feature = "transport-xhttp")]
#[test]
#[ignore = "requires Xray peer binary via XRAY_BIN"]
fn rust_h1_client_reaches_fixed_go_server_matrix() {
    for peer in [PeerKind::Xray] {
        for security in H1InteropSecurity::RUST_CLIENT_CASES {
            for encrypted in H1_INTEROP_ENCRYPTION_CASES {
                if let Err(error) = run_rust_h1_client_to_go_server(peer, security, encrypted) {
                    panic!(
                        "Rust H1 client -> {} {} server with Encryption {} failed: {error}",
                        peer.label(),
                        security.label(),
                        h1_encryption_label(encrypted)
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "requires Xray peer binary via XRAY_BIN"]
fn fixed_go_h1_clients_reach_rust_server_matrix() {
    for peer in [PeerKind::Xray] {
        for security in H1InteropSecurity::GO_CLIENT_CASES {
            for encrypted in H1_INTEROP_ENCRYPTION_CASES {
                if let Err(error) = run_go_h1_client_to_rust_server(peer, security, encrypted) {
                    panic!(
                        "{} {} H1 client with Encryption {} -> Rust server failed: {error}",
                        peer.label(),
                        security.label(),
                        h1_encryption_label(encrypted)
                    );
                }
            }
        }
    }
}

#[test]
fn reality_fixture_matches_x25519_derivation() {
    assert_eq!(
        base64url_no_pad(&test_reality_public_key()),
        REALITY_PUBLIC_KEY
    );
}

#[test]
fn mldsa65_seed_derivation_matches_expected_digest() {
    assert_eq!(
        hex_encode(digest(&SHA256, &test_mldsa65_verify_key()).as_ref()),
        "5da3d9be82b2db5c91e74fab6cd71668c776cbe802c7f7303f7e3e21beb4d7e7"
    );
}

#[test]
#[ignore = "requires Xray peer binary via XRAY_BIN"]
fn xray_mldsa65_direct_reality_handshake() {
    if let Err(error) = run_xray_mldsa65_direct_reality_handshake() {
        panic!("Xray ML-DSA-65 direct Reality handshake failed: {error}");
    }
}

fn run_xray_mldsa65_direct_reality_handshake() -> Result<(), String> {
    let case = StreamingCase {
        name: "xray-encrypted-mldsa65-direct-reality-handshake",
        encrypted: true,
        ..XRAY_MLDSA65_PACKET_CASE
    };
    let peer = PlainProcessPeer::spawn(case)?;
    let verify = base64url_no_pad(&test_mldsa65_verify_key());
    let core_plan = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"]}}}}],
            "outbound":[{{
                "tag":"proxy","protocol":"vless",
                "server":{{"address":"127.0.0.1","port":443}},
                "settings":{{"uuid":"{VLESS_UUID}"}},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "fingerprint":"chrome","serverName":"{SERVER_NAME}",
                        "publicKey":"{REALITY_PUBLIC_KEY}","shortId":"{REALITY_SHORT_ID}",
                        "mldsa65Verify":"{verify}"
                    }}
                }}
            }}],
            "route":{{"final":"proxy"}}
        }}"#
    ))
    .map_err(display_error)?;
    let StreamSecurityPlan::Reality(RealityPlan::Client(plan)) = core_plan.outbounds()[0]
        .stream()
        .expect("VLESS outbound stream plan")
        .security()
    else {
        return Err("direct Reality diagnostic unexpectedly parsed a server plan".to_owned());
    };
    let plan = plan.clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(display_error)?;
    let connector = RealityClientConnector::from_plan(
        &plan,
        [26, 6, 27],
        provider,
        verifier,
        RealityClientDeadlinePolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(3),
            Duration::from_secs(7),
            POLL,
        )
        .map_err(display_error)?,
    )
    .map_err(display_error)?;
    let established = connector
        .connect(peer.server_addr(), CancellationToken::new())
        .map_err(display_error)?;
    drop(established);
    let report = peer.shutdown()?;
    println!(
        "PROCESS_INTEROP|case=xray-mldsa65-direct-reality|peer=xray|mldsa65=verify|pid={}|server_exit={:?}|server_config_redacted_sha256={}|status=pass",
        report.pid,
        report.status.code(),
        report.config_redacted_sha256,
    );
    Ok(())
}

#[cfg(feature = "transport-xhttp")]
fn run_rust_h1_client_to_go_server(
    peer_kind: PeerKind,
    security: H1InteropSecurity,
    encrypted: bool,
) -> Result<(), String> {
    let target = H1TargetFixture::spawn()?;
    let target_addr = target.address();
    let peer = H1ProcessPeer::spawn(peer_kind, security, encrypted)?;
    let server_addr = peer.server_addr();
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks = reservation.local_addr().map_err(display_error)?;
    let plan = h1_rust_client_outbound(security, encrypted, server_addr, socks.port())?;
    let purpose = if security == H1InteropSecurity::Reality {
        PlatformNetworkPurpose::RealityTcp
    } else {
        PlatformNetworkPurpose::VlessRawTcp
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(purpose),
    );
    let prepared = CoreInstanceBuilder::new(plan, NeverResolver, FirstAddress, platform, core_policy())
        .with_vless_client(client_security())
        .prepare()
        .map_err(display_error)?;
    drop(reservation);
    let client = prepared.start().map_err(display_error)?;
    let exchange = h1_packet_socks_exchange(socks, target_addr)?;
    let expected = [H1_INTEROP_READY, H1_INTEROP_DOWNLINK].concat();
    if exchange.reply[..4] != [5, 0, 0, 1] || exchange.downlink != expected {
        return Err(format!("unexpected H1 SOCKS exchange with {} ({})", peer_kind.label(), security.label()));
    }
    target.join()?;
    let deadline = Instant::now() + IO_TIMEOUT;
    let control = client.control();
    loop {
        let snapshot = control.native_raw_socks_snapshot().ok_or("missing native H1 snapshot")?;
        if snapshot.active == 0 && snapshot.directions_closed == 1 {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("H1 SOCKS did not complete naturally: {snapshot:?}"));
        }
        thread::sleep(POLL);
    }
    let report = client.shutdown().map_err(display_error)?;
    let platform_report = report.platform();
    let sockets = platform_report.sockets_created();
    if sockets < 2 {
        return Err(format!("expected separate H1 upload and download sockets: {platform_report:?}"));
    }
    validate_packet_core_report(&report, sockets)?;
    assert_rebind(socks, "native H1 SOCKS listener")?;
    let peer_report = peer.shutdown()?;
    if let Some(observation) = &peer_report.observation {
        validate_observation_report(observation).map_err(|error| {
            format!(
                "{error}; {} {} peer log: {}",
                peer_kind.label(),
                security.label(),
                peer_report.log_tail
            )
        })?;
    }
    assert_rebind(server_addr, "Go H1 server")?;
    assert_rebind(target_addr, "H1 application target")?;
    println!(
        "H1_PROCESS_INTEROP|direction=rust-client-to-go-server|peer={}|security={}|encryption={}|pid={}|server_exit={:?}|server_config_redacted_sha256={}|xmux_max_connections={H1_XMUX_CONNECTIONS}|platform_sockets={}|target_connections=1|cleanup=child-reaped/rebind-pass|status=pass",
        peer_kind.label(),
        security.label(),
        h1_encryption_label(encrypted),
        peer_report.pid,
        peer_report.status.code(),
        peer_report.config_redacted_sha256,
        platform_report.sockets_created(),
    );
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keeps one H1 Go-client to Rust-server interop sequence and evidence assertions together"
)]
fn run_go_h1_client_to_rust_server(
    peer_kind: PeerKind,
    security: H1InteropSecurity,
    encrypted: bool,
) -> Result<(), String> {
    if security == H1InteropSecurity::Reality {
        return Err("fixed Go Reality clients hard-code HTTP/2".to_owned());
    }
    let target = H1TargetFixture::spawn()?;
    let target_addr = target.address();
    let calls = Arc::new(AtomicUsize::new(0));
    let core = h1_rust_server_core(encrypted)?;
    let service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            H1ExactDialer {
                expected: target_addr,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .map_err(display_error)?,
    );
    let xhttp_core = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"xhttp-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{"users":[{{"uuid":"{VLESS_UUID}"}}]}},
                "transport":{{
                    "type":"xhttp",
                    "settings":{{
                        "path":"/xhttp/","mode":"packet-up","httpVersions":["h1"],
                        "padding":{{"bytes":100}},
                        "limits":{{"maxEachPostBytes":4096,"maxBufferedPosts":8}}
                    }}
                }}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .map_err(display_error)?;
    let xhttp = xhttp_core.inbounds()[0]
        .stream()
        .and_then(weneed_config_adapter::StreamPlan::xhttp)
        .ok_or_else(|| "expected XHTTP plan on native inbound".to_owned())?
        .clone();
    let endpoint = match security {
        H1InteropSecurity::Plain => XhttpH1PacketApplicationRouter::spawn_endpoint(
            "127.0.0.1:0".parse().expect("fixed H1 bind address"),
            &xhttp,
            h1_server_policy(),
        ),
        H1InteropSecurity::Tls => XhttpH1PacketApplicationRouter::spawn_tls_endpoint(
            "127.0.0.1:0".parse().expect("fixed H1 bind address"),
            &xhttp,
            h1_server_policy(),
            h1_tls_server_config(),
            Duration::from_secs(5),
        ),
        H1InteropSecurity::Reality => unreachable!("Reality H1 Go clients are capability N/A"),
    }
    .map_err(display_error)?;
    let server_addr = endpoint.local_address();
    let mut client = H1GoClient::spawn(peer_kind, security, encrypted, server_addr)?;
    let socks_addr = client.socks_addr();
    let exchange_worker = thread::spawn(move || h1_packet_socks_exchange(socks_addr, target_addr));

    let operation = drive_go_h1_application(&endpoint, &mut client, &service);

    if operation.is_err() {
        endpoint.force_shutdown();
    }
    let client_report = client.shutdown();
    let exchange = exchange_worker
        .join()
        .map_err(|_| "Go H1 SOCKS exchange worker panicked".to_owned())
        .and_then(|result| result);
    let server_report = endpoint.shutdown().map_err(display_error);
    let target_report = if operation.is_ok() && exchange.is_ok() {
        target.join()
    } else {
        target.shutdown()
    };
    let (termination, exchange, client_report, server_report) = match (
        operation,
        exchange,
        client_report,
        server_report,
        target_report,
    ) {
        (Ok(termination), Ok(exchange), Ok(client), Ok(server), Ok(())) => {
            (termination, exchange, client, server)
        }
        (operation, exchange, client, server, target) => {
            return Err(format!(
                "Go H1 -> Rust operation or cleanup failed: operation={operation:?}; exchange={exchange:?}; client={client:?}; server={server:?}; target={target:?}"
            ));
        }
    };
    validate_go_h1_outcome(
        termination,
        &exchange,
        calls.load(Ordering::Acquire),
        &server_report,
        &client_report,
    )?;
    assert_rebind(server_addr, "Rust H1 server")?;
    assert_rebind(socks_addr, "Go H1 SOCKS listener")?;
    assert_rebind(target_addr, "H1 application target")?;
    println!(
        "H1_PROCESS_INTEROP|direction=go-client-to-rust-server|peer={}|security={}|encryption={}|pid={}|client_exit={:?}|client_config_redacted_sha256={}|downlink_mode=legacy-source-gated|xmux_max_connections={H1_XMUX_CONNECTIONS}|target_connections=1|rust_sessions=0|cleanup=child-reaped/rebind-pass|status=pass",
        peer_kind.label(),
        security.label(),
        h1_encryption_label(encrypted),
        client_report.pid,
        client_report.status.code(),
        client_report.config_redacted_sha256,
    );
    Ok(())
}

fn validate_go_h1_outcome(
    termination: XhttpVlessApplicationTermination,
    exchange: &SocksExchange,
    calls: usize,
    server: &XhttpH1PacketEndpointReport,
    client: &H1GoClientReport,
) -> Result<(), String> {
    let expected_downlink = [H1_INTEROP_READY, H1_INTEROP_DOWNLINK].concat();
    if termination == XhttpVlessApplicationTermination::EndOfStream
        && exchange.reply[..4] == [5, 0, 0, 1]
        && exchange.downlink == expected_downlink
        && calls == 1
        && server.live_sessions() == 0
        && server.transport().snapshot().live_connections() == 0
        && server.transport().snapshot().live_requests() == 0
    {
        return Ok(());
    }
    Err(format!(
        "unexpected Go H1 -> Rust outcome: termination={termination:?}, reply={:?}, downlink={:?}, calls={calls}, server={server:?}, client_log={}",
        &exchange.reply[..4],
        exchange.downlink,
        client.log_tail,
    ))
}

fn drive_go_h1_application(
    endpoint: &XhttpH1PacketServerEndpoint,
    client: &mut H1GoClient,
    service: &Arc<VlessTcpService<NeverResolver, H1ExactDialer, FirstAddress>>,
) -> Result<XhttpVlessApplicationTermination, String> {
    let application_deadline = Instant::now() + PROCESS_START_TIMEOUT;
    let application = loop {
        match endpoint.take_ready_vless_application() {
            Ok(Some(application)) => break application,
            Ok(None) => {}
            Err(error) => return Err(format!("Rust H1 application claim failed: {error}")),
        }
        client.ensure_running()?;
        if Instant::now() >= application_deadline {
            return Err("Go H1 client did not create an application".to_owned());
        }
        thread::sleep(POLL);
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(display_error)?;
    runtime
        .block_on(async {
            tokio::time::timeout(
                IO_TIMEOUT,
                Arc::clone(service).handle_xhttp_h1_application(application),
            )
            .await
        })
        .map_err(|_| "Rust H1 VLESS application timed out".to_owned())?
        .map_err(display_error)
}

#[cfg(feature = "transport-xhttp")]
fn run_streaming_case(case: StreamingCase) -> Result<(), String> {
    let binary = peer_binary(case.peer)?;
    let case_dir = interop_root().join("runtime").join(case.name);
    fs::create_dir_all(&case_dir).map_err(display_error)?;

    let observation = ObservationTarget::spawn(case.mldsa65)?;
    let observation_addr = observation.address();
    let target = TargetFixture::spawn(b"process-uplink", b"xhttp-ready", b"process-downlink")?;
    let target_addr = target.address();
    let server_reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let server_addr = server_reservation.local_addr().map_err(display_error)?;
    let vision_inner_reservation = if case.flow.is_empty() {
        None
    } else {
        Some(weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?)
    };
    let vision_inner_addr = vision_inner_reservation
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()
        .map_err(display_error)?;
    let config_path = case_dir.join("server.json");
    fs::write(
        &config_path,
        server_json(case, server_addr, observation_addr, vision_inner_addr),
    )
    .map_err(display_error)?;

    run_xray_config_preflight(&binary, &config_path, &case_dir, case.peer)?;

    drop(server_reservation);
    drop(vision_inner_reservation);
    let mut server = ManagedXray::spawn(
        &binary,
        &config_path,
        case_dir.join("server.log"),
        case_dir.join("server-process.txt"),
        false,
    )?;
    wait_for_server_ready(server_addr, &mut server)?;

    let socks_reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks_addr = socks_reservation.local_addr().map_err(display_error)?;
    let (core, client_config_redacted_sha256) = start_core(
        case,
        socks_reservation,
        server_addr,
        test_reality_public_key(),
    )?;
    let server_pid = server.pid();
    let exchange = streaming_socks_exchange(socks_addr, target_addr)?;
    let core_report = core.shutdown().map_err(display_error)?;
    let server_status = server.terminate()?;
    let target_result = target.join()?;
    let observation_result = observation.shutdown();

    if exchange.reply[..4] != [5, 0, 0, 1] || exchange.downlink != b"xhttp-readyprocess-downlink" {
        return Err(format!(
            "SOCKS/VLESS process exchange returned reply={:?}, downlink_len={}, core={core_report:?}, target={target_result:?}, observation={observation_result:?}, peer_log={}",
            &exchange.reply[..4],
            exchange.downlink.len(),
            server.log_tail()
        ));
    }
    target_result.map_err(|error| format!("application target failed: {error}"))?;
    let observation_report = observation_result
        .map_err(|error| format!("Reality observation target failed: {error}"))?;
    if observation_report.tls_flights == 0 || observation_report.failed_connections != 0 {
        return Err(format!(
            "unexpected Reality observation report: {observation_report:?}"
        ));
    }
    validate_core_report(&core_report)?;
    assert_rebind(server_addr, "Xray server")?;
    assert_rebind(socks_addr, "Rust SOCKS listener")?;
    assert_rebind(target_addr, "application target")?;
    assert_rebind(observation_addr, "Reality observation target")?;
    if let Some(vision_inner_addr) = vision_inner_addr {
        assert_rebind(vision_inner_addr, "Xray Vision bridge listener")?;
    }
    println!(
        "PROCESS_INTEROP|case={}|peer={}|mode={}|flow={}|pid={}|server_exit={:?}|client_config_redacted_sha256={}|target_connections=1|reality_connections=1|platform_connects=1|status=pass",
        case.name,
        case.peer.label(),
        case.mode,
        if case.flow.is_empty() {
            "plain"
        } else {
            "vision"
        },
        server_pid,
        server_status.code(),
        client_config_redacted_sha256,
    );
    Ok(())
}

#[cfg(feature = "transport-xhttp")]
fn run_packet_downgrade_case(case: StreamingCase) -> Result<(), String> {
    let peer = PlainProcessPeer::spawn(case)?;
    let server_addr = peer.server_addr();
    let observation_addr = peer.observation.address();
    let uplink = b"packet-uplink";
    let initial_downlink = b"packet-ready";
    let downlink = b"packet-downlink";
    let target = TargetFixture::spawn(uplink, initial_downlink, downlink)?;
    let target_addr = target.address();
    let socks_reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks_addr = socks_reservation.local_addr().map_err(display_error)?;
    let (core, client_config_redacted_sha256) = start_core(
        case,
        socks_reservation,
        server_addr,
        test_reality_public_key(),
    )?;
    let exchange = packet_socks_exchange(socks_addr, target_addr, uplink, true)?;
    let target_result = target.join()?;
    let core_report = core.shutdown().map_err(display_error)?;
    let peer_report = peer.shutdown()?;

    if exchange.reply[..4] != [5, 0, 0, 1] || exchange.downlink != b"packet-readypacket-downlink" {
        return Err(format!(
            "Xray packet-up returned reply={:?}, downlink_len={}, core={core_report:?}, target={target_result:?}, peer_log={}",
            &exchange.reply[..4],
            exchange.downlink.len(),
            peer_report.log_tail
        ));
    }
    target_result.map_err(|error| format!("application target failed: {error}"))?;
    validate_observation_report(&peer_report.observation)?;
    validate_packet_core_report(&core_report, 1)?;
    assert_rebind(server_addr, "Xray server")?;
    assert_rebind(socks_addr, "Rust SOCKS listener")?;
    assert_rebind(target_addr, "application target")?;
    assert_rebind(observation_addr, "Reality observation target")?;
    let case_directory = interop_root().join("runtime").join(case.name);
    let binary_sha256 = peer_binary_sha256(&peer_binary(case.peer)?)?;
    fs::write(
        case_directory.join("evidence.txt"),
        format!(
            concat!(
                "test={}\n",
                "direction=rust-client-to-xray-server\n",
                "peer_binary_sha256={}\n",
                "pid={}\n",
                "server_exit={:?}\n",
                "server_config_redacted_sha256={}\n",
                "client_config_redacted_sha256={}\n",
                "vless_encryption=none\n",
                "reality_mldsa65={}\n",
                "transport=H2 packet-up\n",
                "uplink_bytes={}\n",
                "downlink_bytes={}\n",
                "target_connections=1\n",
                "parent_connections=1\n",
                "cleanup=child-reaped/rebind-pass\n",
                "result=pass\n"
            ),
            case.name,
            binary_sha256,
            peer_report.pid,
            peer_report.status.code(),
            peer_report.config_redacted_sha256,
            client_config_redacted_sha256,
            if case.mldsa65 { "on" } else { "off" },
            uplink.len(),
            initial_downlink.len() + downlink.len(),
        ),
    )
    .map_err(display_error)?;
    println!(
        "PROCESS_INTEROP|case={}|peer=xray|mode=packet-up|flow=plain|mldsa65={}|pid={}|server_exit={:?}|server_config_redacted_sha256={}|client_config_redacted_sha256={}|target_connections=1|parent_connections=1|status=pass",
        case.name,
        if case.mldsa65 { "on" } else { "off" },
        peer_report.pid,
        peer_report.status.code(),
        peer_report.config_redacted_sha256,
        client_config_redacted_sha256,
    );
    Ok(())
}

fn run_xray_config_preflight(
    binary: &Path,
    config_path: &Path,
    case_dir: &Path,
    peer: PeerKind,
) -> Result<(), String> {
    let mut preflight = ManagedXray::spawn(
        binary,
        config_path,
        case_dir.join("preflight.log"),
        case_dir.join("preflight-process.txt"),
        true,
    )?;
    let status = preflight.wait_for_exit(PROCESS_EXIT_TIMEOUT)?;
    if status.success() {
        return Ok(());
    }
    Err(format!(
        "{} config preflight exited {status}: {}",
        peer.label(),
        preflight.log_tail()
    ))
}

#[cfg(feature = "transport-xhttp")]
fn validate_core_report(report: &CoreRunReport) -> Result<(), String> {
    validate_packet_core_report(report, 1)
}

#[cfg(feature = "transport-xhttp")]
fn validate_packet_core_report(
    report: &CoreRunReport,
    expected_connects: usize,
) -> Result<(), String> {
    let platform = report.platform();
    if !report.is_clean()
        || report.dispatcher().established() != 1
        || platform.sockets_created() != expected_connects
        || platform.policy_calls() != expected_connects
        || platform.sockets_protected() != expected_connects
        || platform.sockets_bound() != expected_connects
        || platform.connects_started() != expected_connects
        || platform.connects_completed() != expected_connects
        || platform.failures() != 0
    {
        return Err(format!("unexpected packet-up Core report: {report:?}"));
    }
    let native = report.native_raw_socks().ok_or("native XHTTP terminal report missing")?;
    let tasks = native.xhttp_tcp_tasks.ok_or("native XHTTP task counters missing")?;
    if !native.resource_cleanup_clean || native.snapshot.tasks_aborted != 0
        || native.snapshot.session_errors != 0 || native.snapshot.raw_io != 0
        || native.snapshot.active != 0 || native.snapshot.directions_closed != 1
        || tasks.started < expected_connects || tasks.started != tasks.joined || tasks.failed
    {
        return Err(format!("unexpected native XHTTP terminal report: {native:?}"));
    }
    Ok(())
}

#[cfg(feature = "transport-xhttp")]
fn validate_observation_report(report: &ObservationTargetReport) -> Result<(), String> {
    if report.tls_flights == 0 || report.failed_connections != 0 {
        return Err(format!("unexpected Reality observation report: {report:?}"));
    }
    Ok(())
}

#[derive(Debug)]
struct SocksExchange {
    reply: [u8; 10],
    downlink: Vec<u8>,
}

#[cfg(feature = "transport-xhttp")]
fn streaming_socks_exchange(
    listener: SocketAddr,
    target: SocketAddr,
) -> Result<SocksExchange, String> {
    let mut request = socks_connect_request(target);
    request.extend_from_slice(b"process-uplink");
    let mut client = TcpStream::connect(listener).map_err(display_error)?;
    set_socket_timeouts(&client)?;
    client.write_all(&request).map_err(display_error)?;
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("unexpected SOCKS method reply {method:?}"));
    }
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).map_err(display_error)?;
    client.shutdown(Shutdown::Write).map_err(display_error)?;
    let mut downlink = Vec::new();
    client.read_to_end(&mut downlink).map_err(display_error)?;
    Ok(SocksExchange { reply, downlink })
}

#[cfg(feature = "transport-xhttp")]
fn packet_socks_exchange(
    listener: SocketAddr,
    target: SocketAddr,
    uplink: &[u8],
    pipeline_uplink: bool,
) -> Result<SocksExchange, String> {
    let mut request = socks_connect_request(target);
    if pipeline_uplink {
        request.extend_from_slice(uplink);
    }
    let mut client = TcpStream::connect(listener).map_err(display_error)?;
    set_socket_timeouts(&client)?;
    client.write_all(&request).map_err(display_error)?;
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("unexpected SOCKS method reply {method:?}"));
    }
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).map_err(display_error)?;
    if !pipeline_uplink {
        client.write_all(uplink).map_err(display_error)?;
        client.flush().map_err(display_error)?;
    }
    let mut downlink = Vec::new();
    client.read_to_end(&mut downlink).map_err(display_error)?;
    Ok(SocksExchange { reply, downlink })
}

fn h1_packet_socks_exchange(
    listener: SocketAddr,
    target: SocketAddr,
) -> Result<SocksExchange, String> {
    let mut client = TcpStream::connect(listener).map_err(display_error)?;
    set_socket_timeouts(&client)?;
    client
        .write_all(&socks_connect_request(target))
        .map_err(display_error)?;
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("unexpected H1 SOCKS method reply {method:?}"));
    }
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).map_err(display_error)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Ok(SocksExchange {
            reply,
            downlink: Vec::new(),
        });
    }
    client.write_all(H1_INTEROP_UPLINK).map_err(display_error)?;
    client.flush().map_err(display_error)?;
    let expected_length = H1_INTEROP_READY.len() + H1_INTEROP_DOWNLINK.len();
    let mut downlink = vec![0_u8; expected_length];
    client.read_exact(&mut downlink).map_err(display_error)?;
    client.shutdown(Shutdown::Write).map_err(display_error)?;
    let mut trailing = Vec::new();
    client.read_to_end(&mut trailing).map_err(display_error)?;
    if !trailing.is_empty() {
        return Err(format!(
            "H1 SOCKS exchange received {} trailing bytes",
            trailing.len()
        ));
    }
    Ok(SocksExchange { reply, downlink })
}

#[cfg(feature = "transport-xhttp")]
fn start_core(
    case: StreamingCase,
    socks_reservation: TcpListener,
    server: SocketAddr,
    public_key: [u8; 32],
) -> Result<(CoreInstance, String), String> {
    let socks = socks_reservation.local_addr().map_err(display_error)?;
    let config = client_json(case, socks, server, &base64url_no_pad(&public_key));
    let config_redacted_sha256 = redacted_config_sha256(&config);
    let plan = parse_native_config_json(&config).map_err(display_error)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared =
        CoreInstanceBuilder::new(plan, NeverResolver, FirstAddress, platform, core_policy())
            .with_vless_client(client_security())
            .prepare()
            .map_err(display_error)?;
    drop(socks_reservation);
    Ok((
        prepared.start().map_err(display_error)?,
        config_redacted_sha256,
    ))
}

fn wait_for_server_ready(address: SocketAddr, process: &mut ManagedXray) -> Result<(), String> {
    let deadline = Instant::now() + PROCESS_START_TIMEOUT;
    loop {
        if let Some(status) = process.try_status()? {
            return Err(format!(
                "Xray process exited {status} before readiness: {}",
                process.log_tail()
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "Xray listener {address} was not ready: {}",
                process.log_tail()
            ));
        }
        match TcpStream::connect_timeout(&address, remaining.min(Duration::from_millis(100))) {
            Ok(socket) => {
                drop(socket);
                return Ok(());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::AddrNotAvailable
                ) =>
            {
                thread::sleep(POLL);
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

#[cfg(feature = "transport-xhttp")]
fn run_target_exchange(
    listener: &TcpListener,
    expected_uplink: &[u8],
    initial_downlink: &[u8],
    downlink: &[u8],
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut socket = accept_with_deadline(listener, PROCESS_START_TIMEOUT, stop)?;
    socket.set_read_timeout(Some(OBSERVATION_IO_POLL))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    if stop.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "application target was cancelled",
        ));
    }
    socket.write_all(initial_downlink)?;
    socket.write_all(downlink)?;
    socket.flush()?;
    socket.shutdown(Shutdown::Write)?;
    let mut uplink = Vec::with_capacity(expected_uplink.len());
    let mut buffer = [0_u8; 1024];
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "application target was cancelled",
            ));
        }
        match socket.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                uplink.extend_from_slice(&buffer[..read]);
                if uplink.len() > expected_uplink.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "target received excess uplink",
                    ));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    if uplink != expected_uplink {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "target received unexpected uplink",
        ));
    }
    Ok(())
}

fn run_h1_target(listener: &TcpListener, stop: &AtomicBool) -> Result<(), String> {
    let mut socket =
        accept_with_deadline(listener, PROCESS_START_TIMEOUT, stop).map_err(display_error)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket.write_all(H1_INTEROP_READY).map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    let mut uplink = vec![0_u8; H1_INTEROP_UPLINK.len()];
    socket.read_exact(&mut uplink).map_err(display_error)?;
    if uplink != H1_INTEROP_UPLINK {
        return Err(format!("H1 target received unexpected uplink: {uplink:?}"));
    }
    socket
        .write_all(H1_INTEROP_DOWNLINK)
        .map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    socket.shutdown(Shutdown::Write).map_err(display_error)
}

#[cfg(feature = "transport-xhttp")]
fn is_closed_connection(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

fn run_observation_target(
    listener: TcpListener,
    stop: &Arc<AtomicBool>,
    mldsa65_capacity: bool,
    http1_only: bool,
) -> Result<ObservationTargetReport, String> {
    listener.set_nonblocking(true).map_err(display_error)?;
    let mut workers = Vec::new();
    let mut report = ObservationTargetReport::default();
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((socket, _)) => {
                report.accepted += 1;
                if workers.len() >= MAX_OBSERVATION_CONNECTIONS {
                    report.failed_connections += 1;
                    drop(socket);
                    continue;
                }
                let worker_stop = Arc::clone(stop);
                workers.push(thread::spawn(move || {
                    run_observation_connection(socket, &worker_stop, mldsa65_capacity, http1_only)
                }));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) => return Err(display_error(error)),
        }
    }
    drop(listener);
    for worker in workers {
        match worker.join() {
            Ok(ObservationConnectionOutcome::TlsFlight) => report.tls_flights += 1,
            Ok(ObservationConnectionOutcome::Empty) => report.empty_connections += 1,
            Ok(ObservationConnectionOutcome::Cancelled) => report.cancelled_connections += 1,
            Ok(ObservationConnectionOutcome::Failed) | Err(_) => report.failed_connections += 1,
        }
    }
    Ok(report)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObservationConnectionOutcome {
    TlsFlight,
    Empty,
    Cancelled,
    Failed,
}

fn run_observation_connection(
    mut socket: TcpStream,
    stop: &AtomicBool,
    mldsa65_capacity: bool,
    http1_only: bool,
) -> ObservationConnectionOutcome {
    if socket.set_nonblocking(false).is_err()
        || socket.set_read_timeout(Some(OBSERVATION_IO_POLL)).is_err()
        || socket.set_write_timeout(Some(OBSERVATION_IO_POLL)).is_err()
    {
        return ObservationConnectionOutcome::Failed;
    }
    let config = if http1_only {
        http1_observation_server_config()
    } else if mldsa65_capacity {
        mldsa65_observation_server_config()
    } else {
        observation_server_config()
    };
    let mut connection = ServerConnection::new(config)
        .unwrap_or_else(|error| panic!("building observation TLS connection: {error}"));
    loop {
        if stop.load(Ordering::Acquire) {
            return ObservationConnectionOutcome::Cancelled;
        }
        match connection.read_tls(&mut socket) {
            Ok(0) => return ObservationConnectionOutcome::Empty,
            Ok(_) => match connection.process_new_packets() {
                Ok(_) if connection.wants_write() => break,
                Ok(_) => {}
                Err(_) => return ObservationConnectionOutcome::Failed,
            },
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                ) =>
            {
                return ObservationConnectionOutcome::Empty;
            }
            Err(_) => return ObservationConnectionOutcome::Failed,
        }
    }
    let mut first_flight = Vec::new();
    while connection.wants_write() {
        match connection.write_tls(&mut first_flight) {
            Ok(0) | Err(_) => return ObservationConnectionOutcome::Failed,
            Ok(_) => {}
        }
    }
    append_observation_record(&mut first_flight, 768);
    append_observation_record(&mut first_flight, 256);
    append_observation_record(&mut first_flight, 128);
    if socket.write_all(&first_flight).is_err() || socket.flush().is_err() {
        return ObservationConnectionOutcome::Failed;
    }
    let mut buffer = [0_u8; 4096];
    loop {
        if stop.load(Ordering::Acquire) {
            return ObservationConnectionOutcome::Cancelled;
        }
        match socket.read(&mut buffer) {
            Ok(0) => return ObservationConnectionOutcome::TlsFlight,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                ) =>
            {
                return ObservationConnectionOutcome::TlsFlight;
            }
            Err(_) => return ObservationConnectionOutcome::Failed,
        }
    }
}

fn append_observation_record(first_flight: &mut Vec<u8>, total_length: usize) {
    let payload_length = total_length - 5;
    first_flight.extend_from_slice(&[
        23,
        3,
        3,
        u8::try_from(payload_length >> 8).unwrap(),
        u8::try_from(payload_length & 0xff).unwrap(),
    ]);
    first_flight.resize(first_flight.len() + payload_length, 0);
}

fn accept_with_deadline(
    listener: &TcpListener,
    timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "application target was cancelled before accept",
            ));
        }
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "interop listener accept deadline exceeded",
                    ));
                }
                thread::sleep(POLL);
            }
            Err(error) => return Err(error),
        }
    }
}

fn set_socket_timeouts(socket: &TcpStream) -> Result<(), String> {
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(display_error)
}

fn assert_rebind(address: SocketAddr, owner: &str) -> Result<(), String> {
    TcpListener::bind(address)
        .map(drop)
        .map_err(|error| format!("{owner} {address} was not released: {error}"))
}

#[cfg(feature = "transport-xhttp")]
fn core_policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), POLL).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(12), POLL).unwrap();
    let listener = SocksListenerPolicy::new(16, 32, POLL, Duration::from_secs(5), session).unwrap();
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(7))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
}

#[cfg(feature = "transport-xhttp")]
fn client_security() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(7),
        POLL,
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}

fn observation_server_config() -> Arc<ServerConfig> {
    ordinary_observation_server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
}

fn http1_observation_server_config() -> Arc<ServerConfig> {
    ordinary_observation_server_config(vec![b"http/1.1".to_vec()])
}

fn ordinary_observation_server_config(alpn_protocols: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(ORDINARY_LEAF)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
    )
    .unwrap();
    config.alpn_protocols = alpn_protocols;
    Arc::new(config)
}

fn mldsa65_observation_server_config() -> Arc<ServerConfig> {
    static CONFIG: OnceLock<Arc<ServerConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut parameters = CertificateParams::default();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let padding = (0..4 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        parameters
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 2],
                padding,
            ));
        let certificate = parameters.self_signed(&key_pair).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }))
}

fn test_reality_public_key() -> [u8; 32] {
    RealityServerAuthenticator::new(
        &REALITY_PRIVATE_KEY_BYTES,
        RealityServerPolicy::new(vec![SERVER_NAME.to_owned()], vec![REALITY_SHORT_ID_BYTES]),
    )
    .unwrap()
    .public_key()
}

#[cfg(feature = "transport-xhttp")]
fn h1_go_server_json(
    security: H1InteropSecurity,
    encrypted: bool,
    listener: SocketAddr,
    observation: Option<SocketAddr>,
) -> String {
    let security_settings = match security {
        H1InteropSecurity::Plain => r#""security":"none""#.to_owned(),
        H1InteropSecurity::Tls => {
            let certificate = pem_json_array("CERTIFICATE", ORDINARY_LEAF);
            let private_key = pem_json_array("PRIVATE KEY", ORDINARY_LEAF_KEY);
            format!(
                r#""security":"tls","tlsSettings":{{
                    "serverName":"{SERVER_NAME}","alpn":["http/1.1"],
                    "certificates":[{{"certificate":{certificate},"key":{private_key}}}]
                }}"#
            )
        }
        H1InteropSecurity::Reality => {
            let observation = observation.expect("Reality H1 server owns an observation target");
            format!(
                r#""security":"reality","realitySettings":{{
                    "target":"{observation}","serverNames":["{SERVER_NAME}"],
                    "privateKey":"{REALITY_PRIVATE_KEY}","shortIds":["{REALITY_SHORT_ID}"]
                }}"#
            )
        }
    };
    let decryption = if encrypted {
        format!(
            "mlkem768x25519plus.random.60s.100-35-35.{}",
            test_vless_encryption_secret()
        )
    } else {
        "none".to_owned()
    };
    format!(
        r#"{{
            "log":{{"loglevel":"debug"}},
            "inbounds":[{{
                "tag":"h1-server","listen":"{}","port":{},"protocol":"vless",
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","flow":""}}],
                    "decryption":"{decryption}"
                }},
                "streamSettings":{{
                    "network":"xhttp",{security_settings},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"packet-up",
                        "xPaddingBytes":100,"scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,"scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom","tag":"direct",
                "settings":{{"finalRules":[{{"action":"allow"}}]}}
            }}],
            "routing":{{"domainStrategy":"AsIs","rules":[{{
                "type":"field","network":"tcp","outboundTag":"direct"
            }}]}}
        }}"#,
        listener.ip(),
        listener.port(),
    )
}

#[cfg(feature = "transport-xhttp")]
fn h1_rust_client_outbound(
    security: H1InteropSecurity,
    encrypted: bool,
    server: SocketAddr,
    socks_port: u16,
) -> Result<weneed_config_adapter::CoreConfigPlan, String> {
    let security_settings = match security {
        H1InteropSecurity::Plain => r#""type":"none""#.to_owned(),
        H1InteropSecurity::Tls => format!(
            r#""type":"tls","settings":{{"serverName":"{SERVER_NAME}","alpn":["http/1.1"]}}"#
        ),
        H1InteropSecurity::Reality => format!(
            r#""type":"reality","settings":{{"fingerprint":"chrome","serverName":"{SERVER_NAME}","publicKey":"{REALITY_PUBLIC_KEY}","shortId":"{REALITY_SHORT_ID}"}}"#
        ),
    };
    let trust = if security == H1InteropSecurity::Tls {
        let encoded = base64_standard(ORDINARY_ROOT);
        format!(r#","trust":{{"caCerts":["-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"]}}"#)
    } else {
        String::new()
    };
    let encryption = if encrypted {
        format!(
            r#","encryption":{{"scheme":"mlkem768x25519plus","mode":"random","rtt":"0rtt","publicKeys":["{}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}"#,
            test_vless_encryption_public()
        )
    } else {
        String::new()
    };
    let download = if security == H1InteropSecurity::Reality && encrypted {
        format!(
            r#","download":{{"httpVersion":"h1","server":{{"address":"{}","port":{}}},"security":{{{security_settings}}},"dial":{{"tcpKeepAlive":{{"idleSecs":30}}}}}}"#,
            server.ip(), server.port(),
        )
    } else {
        String::new()
    };
    let core = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}{trust}}},
            "inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":{socks_port}}},"settings":{{"versions":["5"]}}}}],
            "outbound":[{{
                "tag":"h1-process-client","protocol":"vless",
                "server":{{"address":"{}","port":{}}},
                "settings":{{
                    "uuid":"{VLESS_UUID}"{encryption}
                }},
                "transport":{{
                    "type":"xhttp",
                    "settings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"packet-up",
                        "httpVersion":"h1",
                        "headers":{{"User-Agent":"curl"}},
                        "padding":{{"bytes":100}},
                        "placement":{{"uplinkData":{{"in":"body"}}}},
                        "packetUp":{{"maxEachPostBytes":4096}},
                        "xmux":{{"maxEntries":1,"maxConnectionsPerEntry":{H1_XMUX_CONNECTIONS},"maxRequests":20}}{download}
                    }}
                }},
                "security":{{{security_settings}}}
            }}],
            "route":{{"final":"h1-process-client"}}
        }}"#,
        server.ip(),
        server.port(),
    ))
    .map_err(display_error)?;
    Ok(core)
}

fn h1_go_client_json(
    security: H1InteropSecurity,
    encrypted: bool,
    socks: SocketAddr,
    server: SocketAddr,
) -> String {
    let security_settings = match security {
        H1InteropSecurity::Plain => r#""security":"none""#.to_owned(),
        H1InteropSecurity::Tls => {
            let certificate_sha256 = hex_encode(digest(&SHA256, ORDINARY_LEAF).as_ref());
            format!(
                r#""security":"tls","tlsSettings":{{
                    "serverName":"{SERVER_NAME}","alpn":["http/1.1"],
                    "pinnedPeerCertSha256":"{certificate_sha256}"
                }}"#
            )
        }
        H1InteropSecurity::Reality => {
            unreachable!("fixed Go Reality clients cannot select H1")
        }
    };
    let encryption = if encrypted {
        format!(
            "mlkem768x25519plus.random.0rtt.100-35-35.{}",
            test_vless_encryption_public()
        )
    } else {
        "none".to_owned()
    };
    format!(
        r#"{{
            "log":{{"loglevel":"debug"}},
            "inbounds":[{{
                "protocol":"socks","tag":"local","listen":"{}","port":{},
                "settings":{{}}
            }}],
            "outbounds":[{{
                "protocol":"vless","tag":"proxy",
                "settings":{{
                    "address":"{}","port":{},"id":"{VLESS_UUID}",
                    "encryption":"{encryption}","flow":""
                }},
                "streamSettings":{{
                    "network":"xhttp",{security_settings},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"packet-up",
                        "xPaddingBytes":100,"scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,"scStreamUpServerSecs":20,
                        "xmux":{{"maxConnections":{H1_XMUX_CONNECTIONS},"hMaxRequestTimes":20}}
                    }}
                }}
            }}]
        }}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port(),
    )
}

fn h1_rust_server_core(encrypted: bool) -> Result<weneed_config_adapter::CoreConfigPlan, String> {
    let decryption = if encrypted {
        format!(
            r#","decryption":{{"scheme":"mlkem768x25519plus","mode":"random","ticketSecs":60,"privateKeys":["{}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}"#,
            test_vless_encryption_secret()
        )
    } else {
        String::new()
    };
    parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{
                    "users":[{{"uuid":"{VLESS_UUID}"}}]{decryption}
                }},
                "transport":{{"type":"tcp"}}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .map_err(display_error)
}

fn h1_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn h1_server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        16,
        64,
        H1ServerTimeouts::new(
            Duration::from_secs(5),
            Duration::from_secs(8),
            Duration::from_secs(30),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .expect("fixed H1 process server timeouts are valid"),
        H1CodecLimits::default(),
    )
    .expect("fixed H1 process server policy is valid")
}

fn h1_tls_server_config() -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(h1_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("fixed H1 TLS protocol set is valid")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .expect("fixed H1 TLS certificate is valid");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn server_json(
    case: StreamingCase,
    listener: SocketAddr,
    observation: SocketAddr,
    vision_inner: Option<SocketAddr>,
) -> String {
    if let Some(vision_inner) = vision_inner {
        assert!(!case.encrypted && !case.mldsa65);
        return vision_server_json(case.flow, case.mode, listener, observation, vision_inner);
    }
    let decryption = if case.encrypted {
        format!(
            "mlkem768x25519plus.random.60s.100-35-35.{}",
            test_vless_encryption_secret()
        )
    } else {
        "none".to_owned()
    };
    let mldsa65_seed = if case.mldsa65 {
        format!(
            r#","mldsa65Seed":"{}""#,
            base64url_no_pad(&MLDSA65_SEED_BYTES)
        )
    } else {
        String::new()
    };
    format!(
        r#"{{
            "log":{{"loglevel":"warning"}},
            "inbounds":[{{
                "tag":"public-h2","listen":"{}","port":{},"protocol":"vless",
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","flow":"{}"}}],
                    "decryption":"{decryption}"
                }},
                "streamSettings":{{
                    "network":"xhttp","security":"reality",
                    "realitySettings":{{
                        "target":"{observation}","serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY}","shortIds":["{REALITY_SHORT_ID}"]{mldsa65_seed}
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"{}",
                        "xPaddingBytes":100,"scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,"scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom","tag":"direct",
                "settings":{{"finalRules":[{{"action":"allow"}}]}}
            }}],
            "routing":{{"domainStrategy":"AsIs","rules":[{{
                "type":"field","network":"tcp","outboundTag":"direct"
            }}]}}
        }}"#,
        listener.ip(),
        listener.port(),
        case.flow,
        case.mode,
    )
}

fn vision_server_json(
    flow: &str,
    mode: &str,
    listener: SocketAddr,
    observation: SocketAddr,
    vision_inner: SocketAddr,
) -> String {
    let certificate = pem_json_array("CERTIFICATE", ORDINARY_LEAF);
    let private_key = pem_json_array("PRIVATE KEY", ORDINARY_LEAF_KEY);
    let certificate_sha256 = hex_encode(digest(&SHA256, ORDINARY_LEAF).as_ref());
    format!(
        r#"{{
            "log":{{"loglevel":"warning"}},
            "inbounds":[{{
                "tag":"public-h2","listen":"{}","port":{},
                "protocol":"dokodemo-door",
                "settings":{{"address":"{}","port":{},"network":"tcp"}},
                "streamSettings":{{
                    "network":"xhttp","security":"reality",
                    "realitySettings":{{
                        "target":"{observation}","serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY}","shortIds":["{REALITY_SHORT_ID}"]
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"{mode}",
                        "xPaddingBytes":100,"scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,"scStreamUpServerSecs":20
                    }}
                }}
            }},{{
                "tag":"vision-inner","listen":"{}","port":{},"protocol":"vless",
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","flow":"{flow}"}}],
                    "decryption":"none"
                }},
                "streamSettings":{{
                    "network":"raw","security":"tls",
                    "tlsSettings":{{
                        "alpn":["http/1.1"],
                        "certificates":[{{
                            "certificate":{certificate},
                            "key":{private_key}
                        }}]
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom","tag":"vision-bridge",
                "settings":{{"finalRules":[{{"action":"allow"}}]}},
                "streamSettings":{{
                    "network":"raw","security":"tls",
                    "tlsSettings":{{
                        "serverName":"vision-inner.test",
                        "alpn":["http/1.1"],
                        "pinnedPeerCertSha256":"{certificate_sha256}"
                    }}
                }}
            }},{{
                "protocol":"freedom","tag":"direct",
                "settings":{{"finalRules":[{{"action":"allow"}}]}}
            }}],
            "routing":{{"domainStrategy":"AsIs","rules":[{{
                "type":"field","inboundTag":["public-h2"],
                "outboundTag":"vision-bridge"
            }},{{
                "type":"field","inboundTag":["vision-inner"],
                "outboundTag":"direct"
            }}]}}
        }}"#,
        listener.ip(),
        listener.port(),
        vision_inner.ip(),
        vision_inner.port(),
        vision_inner.ip(),
        vision_inner.port(),
    )
}

#[cfg(feature = "transport-xhttp")]
fn client_json(
    case: StreamingCase,
    socks: SocketAddr,
    server: SocketAddr,
    public_key: &str,
) -> String {
    let packet_up = if case.mode == "packet-up" {
        r#","packetUp":{"maxEachPostBytes":4096},"xmux":{"maxConnections":1,"maxRequests":20}"#
    } else {
        ""
    };
    let encryption = if case.encrypted {
        format!(
            r#","encryption":{{"scheme":"mlkem768x25519plus","mode":"random","rtt":"0rtt","publicKeys":["{}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}"#,
            test_vless_encryption_public()
        )
    } else {
        String::new()
    };
    let flow = match case.flow {
        "" => String::new(),
        "xtls-rprx-vision" | "vision" => r#","flow":"vision""#.to_owned(),
        other => format!(r#","flow":"{other}""#),
    };
    let mldsa65_verify = if case.mldsa65 {
        format!(
            r#","mldsa65Verify":"{}""#,
            base64url_no_pad(&test_mldsa65_verify_key())
        )
    } else {
        String::new()
    };
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"local","protocol":"socks",
                "listen":{{"address":"{}","port":{}}},
                "settings":{{"versions":["5"]}}
            }}],
            "outbound":[{{
                "tag":"proxy","protocol":"vless",
                "server":{{"address":"{}","port":{}}},
                "settings":{{
                    "uuid":"{VLESS_UUID}"{encryption}{flow}
                }},
                "transport":{{
                    "type":"xhttp",
                    "settings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"{}",
                        "httpVersion":"h2","padding":{{"bytes":100}}{packet_up}
                    }}
                }},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "fingerprint":"chrome","serverName":"{SERVER_NAME}",
                        "publicKey":"{public_key}","shortId":"{REALITY_SHORT_ID}"{mldsa65_verify}
                    }}
                }}
            }}],
            "route":{{"final":"proxy"}}
        }}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port(),
        case.mode,
    )
}

fn test_vless_encryption_secret() -> String {
    base64url_no_pad(&VLESS_ENCRYPTION_SECRET_BYTES)
}

fn test_vless_encryption_public() -> String {
    let public = x25519_public_key(&VLESS_ENCRYPTION_SECRET_BYTES)
        .expect("the fixed process-test X25519 secret is valid");
    base64url_no_pad(&public)
}

fn test_mldsa65_verify_key() -> Vec<u8> {
    RealityCertificateTemplate::generate_with_mldsa65_seed(&MLDSA65_SEED_BYTES)
        .expect("the fixed process-test ML-DSA-65 seed is valid")
        .mldsa65_verify_key()
        .expect("the seeded certificate template has an ML-DSA-65 verifying key")
        .to_vec()
}

fn socks_connect_request(target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("process interop target must be IPv4")
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    request
}

fn peer_binary(peer: PeerKind) -> Result<PathBuf, String> {
    let path = std::env::var_os(peer.env_name()).map_or_else(
        || interop_root().join("bin").join(peer.binary_name()),
        PathBuf::from,
    );
    if !path.is_file() {
        return Err(format!(
            "{} binary not found at {}",
            peer.label(),
            path.display()
        ));
    }
    Ok(path)
}

#[cfg(feature = "transport-xhttp")]
fn peer_binary_sha256(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path)
        .map_err(|error| format!("reading binary {}: {error}", path.display()))?;
    Ok(hex_encode(digest(&SHA256, &bytes).as_ref()))
}

fn interop_root() -> PathBuf {
    std::env::var_os("WENEED_INTEROP_DIR").map_or_else(
        || std::env::temp_dir().join("weneed-interop"),
        PathBuf::from,
    )
}

fn create_log(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(display_error)
}

fn pem_json_array(label: &str, der: &[u8]) -> String {
    let encoded = base64_standard(der);
    let mut lines = Vec::with_capacity(encoded.len().div_ceil(64) + 2);
    lines.push(format!("-----BEGIN {label}-----"));
    for chunk in encoded.as_bytes().chunks(64) {
        lines.push(String::from_utf8_lossy(chunk).into_owned());
    }
    lines.push(format!("-----END {label}-----"));
    format!(
        "[{}]",
        lines
            .iter()
            .map(|line| format!("{line:?}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        } else {
            output.push('=');
        }
    }
    output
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

fn redacted_config_sha256(config: &str) -> String {
    let redacted = config
        .replace(REALITY_PRIVATE_KEY, "<redacted-reality-private-key>")
        .replace(
            &test_vless_encryption_secret(),
            "<redacted-vless-encryption-secret>",
        )
        .replace(
            &base64url_no_pad(&MLDSA65_SEED_BYTES),
            "<redacted-mldsa65-seed>",
        )
        .replace(REALITY_SHORT_ID, "<redacted-reality-short-id>")
        .replace(VLESS_UUID, "<redacted-vless-uuid>");
    hex_encode(digest(&SHA256, redacted.as_bytes()).as_ref())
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

#[cfg(feature = "transport-xhttp")]
#[path = "support/go_duplex_interop.rs"]
mod go_duplex_interop;
