// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Duplex interop: real Rust SOCKS -> pinned Xray inbound -> silent/banner TCP.
//! All process tests are explicit opt-in and each invocation creates a new
//! evidence directory. The H2 public endpoint is Reality/H2; H1 and H3 use the
//! registered ordinary TLS fixture. No synthetic SOCKS relay is used here.

use super::*;
use std::net::UdpSocket;
#[cfg(feature = "transport-xhttp-h3")]
use weneed_protocols::vless_quic::client::peer_probe::PeerProbe;
use weneed_runtime::{CoreControl, CoreSocksExecutionMode};

const D_IO: Duration = Duration::from_secs(10);
const D_TARGET: Duration = Duration::from_secs(90);
const D_FIRST: usize = 1024;
const D_BYTES: usize = 49152;
const D_BANNER: &[u8] = b"duplex-interop-banner\n";
const CERT_IDENTITIES: [(&str, &str); 3] = [
    ("cert.pem", "546bbd701cdad4976baafcee284e2609974d1b0f3b70ebdea000b959f389e9ba"),
    ("priv.key", "1a0066fcd8be2b1397002fe040bb28c221c539ef44d165556d56eb107f78c4c2"),
    ("ca.pem", "1dabfeda5e2efd6c2e08c0fc296751e85343e07be2bbef62f228c931bca3a7c4"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Transport {
    H1,
    H2,
    #[cfg(feature = "transport-xhttp-h3")]
    H3,
}

impl Transport {
    const fn label(self) -> &'static str {
        match self {
            Self::H1 => "h1-tls",
            Self::H2 => "h2-reality",
            #[cfg(feature = "transport-xhttp-h3")]
            Self::H3 => "h3-tls",
        }
    }

    const fn is_udp(self) -> bool {
        match self {
            Self::H1 | Self::H2 => false,
            #[cfg(feature = "transport-xhttp-h3")]
            Self::H3 => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CloseOrder {
    TargetFirst,
    ClientFirst,
}

#[derive(Clone, Copy, Debug)]
struct Case {
    transport: Transport,
    encrypted: bool,
    banner: bool,
    pipelined: bool,
    close: CloseOrder,
}

impl Case {
    fn label(self) -> String {
        format!("{}-enc{}-{}-{}-{:?}", self.transport.label(), self.encrypted,
            if self.banner { "banner" } else { "silent" },
            if self.pipelined { "pipelined" } else { "waiting" }, self.close)
    }
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and local TLS fixture"]
fn xray_real_socks_h1_duplex_matrix() {
    run_matrix(Transport::H1).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and local TLS fixture"]
fn xray_real_socks_h2_duplex_matrix() {
    run_matrix(Transport::H2).unwrap_or_else(|error| panic!("{error}"));
}

#[cfg(feature = "transport-xhttp-h3")]
#[test]
#[ignore = "requires Xray peer via XRAY_BIN and local TLS fixture"]
fn xray_real_socks_h3_duplex_matrix() {
    run_matrix(Transport::H3).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and a fresh WENEED_INTEROP_DIR"]
fn xray_h1_rust_client_original_matrix() {
    original_h1_matrix(true).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and a fresh WENEED_INTEROP_DIR"]
fn xray_h1_go_client_original_matrix() {
    original_h1_matrix(false).unwrap_or_else(|error| panic!("{error}"));
}

fn original_h1_matrix(rust_client: bool) -> Result<(), String> {
    if std::env::var_os("WENEED_INTEROP_DIR").is_none() {
        return Err("set WENEED_INTEROP_DIR to a fresh duplex interop run root; historical defaults are forbidden for this wrapper".to_owned());
    }
    let binary = peer_binary(PeerKind::Xray)?;
    let root = interop_root().join("runtime");
    let securities = if rust_client { H1InteropSecurity::RUST_CLIENT_CASES.as_slice() }
        else { H1InteropSecurity::GO_CLIENT_CASES.as_slice() };
    // Match existing helper paths before running anything that can truncate a log.
    for security in securities {
        for encrypted in H1_INTEROP_ENCRYPTION_CASES {
            let case = if rust_client {
                format!("h1-rust-client-to-xray-{}-encryption-{}", security.label(), h1_encryption_label(encrypted))
            } else {
                format!("h1-xray-{}-encryption-{}-client-to-rust", security.label(), h1_encryption_label(encrypted))
            };
            if root.join(&case).exists() { return Err(format!("refusing to overwrite original H1 evidence: {case}")); }
        }
    }
    fs::create_dir_all(&root).map_err(display_error)?;
    let direction = if rust_client { "rust-client" } else { "go-client" };
    let mut identity = OpenOptions::new().write(true).create_new(true)
        .open(root.join(format!("xray-only-{direction}-identity.txt"))).map_err(display_error)?;
    writeln!(identity, "binary={}\nsha256={}\ncells={}\n", binary.display(), peer_binary_sha256(&binary)?, securities.len() * 2).map_err(display_error)?;
    for security in securities {
        for encrypted in H1_INTEROP_ENCRYPTION_CASES {
            if rust_client { run_rust_h1_client_to_go_server(PeerKind::Xray, *security, encrypted)?; }
            else { run_go_h1_client_to_rust_server(PeerKind::Xray, *security, encrypted)?; }
        }
    }
    Ok(())
}

fn run_matrix(transport: Transport) -> Result<(), String> {
    let binary = peer_binary(PeerKind::Xray)?;
    let certs = std::env::var_os("WENEED_XHTTP_INTEROP_CERT_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| {
            "set WENEED_XHTTP_INTEROP_CERT_DIR to the local TLS fixture directory".to_owned()
        })?;
    for (name, expected) in CERT_IDENTITIES {
        let actual = hex_encode(digest(&SHA256, &fs::read(certs.join(name)).map_err(display_error)?).as_ref());
        if actual != expected {
            return Err(format!("registered TLS {name} hash mismatch: {actual}"));
        }
    }
    let evidence = std::env::var_os("WENEED_DUPLEX_INTEROP_DIR").map_or_else(
        || interop_root().join("go-duplex"),
        PathBuf::from,
    );
    fs::create_dir_all(&evidence).map_err(display_error)?;
    let root = evidence.join(format!("{}-{}-{}", transport.label(), unix_millis(), std::process::id()));
    // create_dir deliberately rejects reuse; no prior final artifact is overwritten.
    fs::create_dir(&root).map_err(display_error)?;
    fs::write(root.join("identity.txt"), format!(
        "go_binary={}\ngo_sha256={}\ncert_dir={}\ncert_identities={CERT_IDENTITIES:?}\nrust_test_binary={}\nrust_test_sha256={}\ntransport={}\nio_seconds=10\npayload_bytes={D_BYTES}\nfirst_phase_bytes={D_FIRST}\ncell_count=9\n",
        binary.display(), peer_binary_sha256(&binary)?, certs.display(),
        std::env::current_exe().map_err(display_error)?.display(),
        hex_encode(digest(&SHA256, &fs::read(std::env::current_exe().map_err(display_error)?).map_err(display_error)?).as_ref()),
        transport.label(),
    )).map_err(display_error)?;
    let mut cases = Vec::new();
    for encrypted in [false, true] {
        for banner in [false, true] {
            for pipelined in [false, true] {
                cases.push(Case { transport, encrypted, banner, pipelined, close: CloseOrder::TargetFirst });
            }
        }
    }
    cases.push(Case { transport, encrypted: true, banner: true, pipelined: true, close: CloseOrder::ClientFirst });
    let mut failures = Vec::new();
    for case in cases {
        let directory = root.join(case.label());
        fs::create_dir(&directory).map_err(display_error)?;
        let result = run_case(case, &binary, &certs, &directory);
        fs::write(directory.join("result.txt"), format!("case={}\nresult={result:?}\n", case.label())).map_err(display_error)?;
        if let Err(error) = result {
            failures.push(format!("{}: {error}; evidence={}", case.label(), directory.display()));
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n"));
    }
    println!("GO_DUPLEX_MATRIX|transport={}|passed=9|evidence={}", transport.label(), root.display());
    Ok(())
}

struct GoPeer {
    process: ManagedXray,
    address: SocketAddr,
    observation: Option<ObservationTarget>,
    udp: bool,
}

impl GoPeer {
    fn spawn(case: Case, binary: &Path, certs: &Path, directory: &Path) -> Result<Self, String> {
        let observation = if case.transport == Transport::H2 {
            Some(ObservationTarget::spawn(false)?)
        } else { None };
        let (tcp, udp) = if case.transport.is_udp() {
            let (tcp, udp) = weneed_protocols::test_ports::reserve_v4_tcp_udp().map_err(display_error)?;
            (tcp, Some(udp))
        } else {
            (weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?, None)
        };
        let address = tcp.local_addr().map_err(display_error)?;
        let config = match &observation {
            Some(observation) => server_json(StreamingCase {
                name: "r2-1-go-duplex", peer: PeerKind::Xray, flow: "", mode: "packet-up",
                encrypted: case.encrypted, mldsa65: false,
            }, address, observation.address(), None),
            None => tls_server_json(case, address, certs),
        };
        let config_path = directory.join("server.json");
        fs::write(&config_path, &config).map_err(display_error)?;
        fs::write(directory.join("config-identity.txt"), format!("redacted_sha256={}\n", redacted_config_sha256(&config))).map_err(display_error)?;
        run_xray_config_preflight(binary, &config_path, directory, PeerKind::Xray)?;
        drop((tcp, udp));
        let process = ManagedXray::spawn(binary, &config_path, directory.join("go.log"), directory.join("go-process.txt"), false)?;
        let mut peer = Self { process, address, observation, udp: case.transport.is_udp() };
        if peer.udp {
            // Go's owned startup log is readiness only. The actual authenticated
            // H3 exchange below, not a TCP probe, proves the UDP listener works.
            let deadline = Instant::now() + PROCESS_START_TIMEOUT;
            loop {
                if let Some(status) = peer.process.try_status()? {
                    return Err(format!("Go exited before H3 readiness: {status}"));
                }
                if fs::read_to_string(&peer.process.log_path).unwrap_or_default().contains(" started") { break; }
                if Instant::now() >= deadline { return Err("Go H3 startup log deadline".to_owned()); }
                thread::sleep(POLL);
            }
        } else {
            wait_for_server_ready(address, &mut peer.process)?;
        }
        Ok(peer)
    }

    fn shutdown(mut self) -> Result<String, String> {
        let pid = self.process.pid();
        if let Some(status) = self.process.try_status()? {
            return Err(format!("Go unexpectedly exited before controlled fixture shutdown: {status}"));
        }
        self.process.record("controlled-fixture-termination", None)?;
        let status = self.process.terminate()?;
        if let Some(observation) = self.observation.take() {
            let address = observation.address();
            validate_observation_report(&observation.shutdown()?)?;
            assert_rebind(address, "Reality observation")?;
        }
        assert_rebind(self.address, "Go TCP listener")?;
        if self.udp { udp_rebind(self.address, "Go H3 listener")?; }
        Ok(format!("owned_go_pid={pid}|owned_go_remaining=0|go_shutdown=controlled-fixture-termination|go_exit={:?}|go_tcp_rebind=true|go_udp_rebind={}", status.code(), self.udp))
    }
}

fn tls_server_json(case: Case, address: SocketAddr, certs: &Path) -> String {
    let alpn = if case.transport.is_udp() { "h3" } else { "http/1.1" };
    let decryption = if case.encrypted {
        format!("mlkem768x25519plus.random.60s.100-35-35.{}", test_vless_encryption_secret())
    } else { "none".to_owned() };
    let certificate = certs.join("cert.pem").to_string_lossy().replace('\\', "/");
    let key = certs.join("priv.key").to_string_lossy().replace('\\', "/");
    format!(r#"{{"log":{{"loglevel":"debug"}},"inbounds":[{{"tag":"duplex","listen":"{}","port":{},"protocol":"vless","settings":{{"clients":[{{"id":"{VLESS_UUID}"}}],"decryption":"{decryption}"}},"streamSettings":{{"network":"xhttp","security":"tls","tlsSettings":{{"serverName":"localhost","alpn":["{alpn}"],"certificates":[{{"certificateFile":{certificate:?},"keyFile":{key:?}}}]}},"xhttpSettings":{{"host":"localhost","path":"/xhttp/","mode":"packet-up","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8}}}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#, address.ip(), address.port())
}

fn start_client(case: Case, physical: SocketAddr, certs: &Path) -> Result<CoreInstance, String> {
    let hold = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let local = hold.local_addr().map_err(display_error)?;
    let config = client_outbound(case, physical, local, certs)?;
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
    let prepared = CoreInstanceBuilder::new(config, NeverResolver, FirstAddress, platform, core_policy())
        .with_vless_client(client_security())
        .prepare().map_err(display_error)?;
    if prepared.status().socks_execution_mode() != CoreSocksExecutionMode::NativeVlessRawExperimental {
        return Err("unexpected execution path for native XHTTP client".into());
    }
    drop(hold);
    prepared.start().map_err(display_error)
}

fn client_outbound(case: Case, address: SocketAddr, socks: SocketAddr, certs: &Path) -> Result<weneed_config_adapter::CoreConfigPlan, String> {
    let (security, http_version, xmux) = if case.transport == Transport::H2 {
        (
            format!(r#""security":{{"type":"reality","settings":{{"fingerprint":"chrome","serverName":"{SERVER_NAME}","publicKey":"{REALITY_PUBLIC_KEY}","shortId":"{REALITY_SHORT_ID}"}}}}"#),
            "h2",
            r#""maxConnections":1,"maxRequests":1000"#,
        )
    } else if case.transport.is_udp() {
        (
            r#""security":{"type":"tls","settings":{"serverName":"localhost","alpn":["h3"]}}"#.to_owned(),
            "h3",
            r#""maxConnections":1,"maxRequests":1000"#,
        )
    } else {
        (
            r#""security":{"type":"tls","settings":{"serverName":"localhost","alpn":["http/1.1"]}}"#.to_owned(),
            "h1",
            r#""maxEntries":1,"maxConnectionsPerEntry":2,"maxRequests":1000"#,
        )
    };
    let host = if case.transport == Transport::H2 { SERVER_NAME } else { "localhost" };
    let encryption_field = if case.encrypted {
        format!(
            r#","encryption":{{"scheme":"mlkem768x25519plus","mode":"random","rtt":"0rtt","publicKeys":["{}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}"#,
            test_vless_encryption_public()
        )
    } else {
        String::new()
    };
    let ca = serde_json::to_string(&certs.join("ca.pem")).map_err(display_error)?;
    let socks_port = socks.port();
    let core = weneed_config_adapter::parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}},"trust":{{"caCertFiles":[{ca}]}}}},"inbound":[{{"tag":"socks","protocol":"socks","listen":{{"address":"127.0.0.1","port":{socks_port}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"r2-1-duplex","protocol":"vless","server":{{"address":"{}","port":{}}},"settings":{{"uuid":"{VLESS_UUID}"{encryption_field}}},"transport":{{"type":"xhttp","settings":{{"host":"{host}","path":"/xhttp/","mode":"packet-up","httpVersion":"{http_version}","headers":{{"User-Agent":"curl"}},"padding":{{"bytes":100}},"placement":{{"uplinkData":{{"in":"body"}}}},"packetUp":{{"maxEachPostBytes":4096}},"xmux":{{{xmux}}}}}}},{security}}}],"route":{{"final":"r2-1-duplex"}}}}"#,
        address.ip(),
        address.port()
    ))
    .map_err(display_error)?;
    Ok(core)
}

#[derive(Default, Debug)]
struct TargetReport {
    connections: usize,
    bytes: usize,
    half_closed: bool,
    uplink_terminal: &'static str,
    uplink_terminal_phase: usize,
}

struct Target {
    address: SocketAddr,
    bytes: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    cleanup_phase: Arc<AtomicUsize>,
    observed_eof: std::sync::mpsc::Receiver<()>,
    owner: Option<JoinHandle<Result<TargetReport, String>>>,
}

impl Target {
    fn spawn(case: Case) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        listener.set_nonblocking(true).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let bytes = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let cleanup_phase = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&bytes);
        let cancelled = Arc::clone(&stop);
        let phase = Arc::clone(&cleanup_phase);
        let (eof_sender, observed_eof) = std::sync::mpsc::sync_channel(1);
        let owner = thread::Builder::new().name("r2-1-duplex-target".to_owned()).spawn(move || {
            run_target(&listener, case, &observed, &cancelled, &phase, &eof_sender)
        }).map_err(display_error)?;
        Ok(Self { address, bytes, stop, cleanup_phase, observed_eof, owner: Some(owner) })
    }

    fn shutdown(mut self) -> Result<TargetReport, String> {
        self.stop.store(true, Ordering::Release);
        self.owner.take().ok_or("target already joined")?.join().map_err(|_| "target panicked".to_owned())?
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(owner) = self.owner.take() { let _ = owner.join(); }
    }
}

fn run_target(listener: &TcpListener, case: Case, observed: &AtomicUsize, stop: &AtomicBool, cleanup_phase: &AtomicUsize, eof: &std::sync::mpsc::SyncSender<()>) -> Result<TargetReport, String> {
    let deadline = Instant::now() + D_TARGET;
    let mut report = TargetReport::default();
    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
        let mut socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => { thread::sleep(POLL); continue; }
            Err(error) => return Err(display_error(error)),
        };
        report.connections += 1;
        if report.connections != 1 { return Err("target saw a duplicate connection / outer establish replay".to_owned()); }
        socket.set_nonblocking(false).map_err(display_error)?;
        socket.set_read_timeout(Some(OBSERVATION_IO_POLL)).map_err(display_error)?;
        socket.set_write_timeout(Some(D_IO)).map_err(display_error)?;
        if case.banner { socket.write_all(D_BANNER).map_err(display_error)?; }
        let expected = payload();
        for phase in [&expected[..D_FIRST], &expected[D_FIRST..]] {
            let mut received = vec![0; phase.len()];
            target_read_exact(&mut socket, &mut received, observed, stop, Instant::now() + D_IO)?;
            report.bytes += received.len();
            if received != phase { return Err(format!("target payload differs in phase ending at {}", report.bytes)); }
            socket.write_all(&received).map_err(display_error)?;
        }
        if case.close == CloseOrder::TargetFirst {
            socket.shutdown(Shutdown::Write).map_err(display_error)?;
            report.half_closed = true;
        }
        // Packet-up has no independent uplink FIN. Target-initiated write
        // half-close and the client's natural downlink EOF are the wire claim.
        // Observe the reverse terminal separately, including its cleanup phase;
        // a fixture kill must never masquerade as a protocol half-close.
        loop {
            if case.close == CloseOrder::ClientFirst { socket.shutdown(Shutdown::Write).map_err(display_error)?; }
    match socket.read(&mut [0; 1]) {
                Ok(0) => { report.uplink_terminal = "eof"; let _ = eof.try_send(()); break; }
                Ok(_) => return Err("target received trailing / duplicate payload".to_owned()),
                Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                    if stop.load(Ordering::Acquire) {
                        report.uplink_terminal = "not-observed-before-target-stop";
                        break;
                    }
                    if Instant::now() >= deadline { return Err("target owner absolute deadline while observing uplink".to_owned()); }
                }
                Err(error) if is_closed_connection(error.kind()) && cleanup_phase.load(Ordering::Acquire) != 0 => {
                    report.uplink_terminal = "reset-during-owned-cleanup";
                    break;
                }
                Err(error) => return Err(format!("target uplink failed before owned cleanup: {error}")),
            }
        }
        report.uplink_terminal_phase = cleanup_phase.load(Ordering::Acquire);
        // Keep accepting until all client and Go owners are gone, so a second
        // establish cannot hide behind dropping the target listener early.
    }
    if Instant::now() >= deadline { return Err("target owner absolute deadline".to_owned()); }
    // Include connects already queued when the stop bit became visible.
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => return Err("duplicate target connection queued at shutdown".to_owned()),
        Err(error) => return Err(display_error(error)),
    }
    if report.connections != 1 || report.bytes != D_BYTES || report.half_closed != (case.close == CloseOrder::TargetFirst) {
        return Err(format!("incomplete target: {report:?}"));
    }
    Ok(report)
}

fn target_read_exact(socket: &mut TcpStream, buffer: &mut [u8], observed: &AtomicUsize, stop: &AtomicBool, deadline: Instant) -> Result<(), String> {
    let mut filled = 0;
    while filled != buffer.len() {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline { return Err(format!("target read deadline at {filled}/{}", buffer.len())); }
        match socket.read(&mut buffer[filled..]) {
            Ok(0) => return Err(format!("target early EOF at {filled}/{}", buffer.len())),
            Ok(count) => { filled += count; observed.fetch_add(count, Ordering::AcqRel); }
            Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(error) => return Err(display_error(error)),
        }
    }
    Ok(())
}

fn payload() -> Vec<u8> {
    (0..D_BYTES).map(|index| u8::try_from((index * 31 + 7) % 256).expect("modulo byte")).collect()
}

fn exchange(case: Case, socks: SocketAddr, target: &Target) -> Result<String, String> {
    let mut socket = TcpStream::connect_timeout(&socks, D_IO).map_err(display_error)?;
    socket.set_read_timeout(Some(D_IO)).map_err(display_error)?;
    socket.set_write_timeout(Some(D_IO)).map_err(display_error)?;
    let payload = payload();
    let request = socks_connect_request(target.address);
    let started = Instant::now();
    if case.pipelined {
        socket.write_all(&[request.as_slice(), &payload[..D_FIRST]].concat()).map_err(display_error)?;
    } else {
        socket.write_all(&request).map_err(display_error)?;
    }
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] { return Err(format!("SOCKS method: {method:?}")); }
    let mut success = [0; 10];
    socket.read_exact(&mut success).map_err(display_error)?;
    if success[..4] != [5, 0, 0, 1] { return Err(format!("SOCKS did not succeed: {success:?}")); }
    let success_us = started.elapsed().as_micros();
    let bytes_at_success = target.bytes.load(Ordering::Acquire);
    if !case.pipelined {
        if bytes_at_success != 0 { return Err(format!("target received {bytes_at_success} before waiting client sent any application bytes")); }
        socket.write_all(&payload[..D_FIRST]).map_err(display_error)?;
    }
    let first = [if case.banner { D_BANNER } else { &[] }, &payload[..D_FIRST]].concat();
    let mut received = vec![0; first.len()];
    socket.read_exact(&mut received).map_err(display_error)?;
    if received != first { return Err("phase 1 / banner mismatch, or duplicate SOCKS reply".to_owned()); }
    socket.write_all(&payload[D_FIRST..]).map_err(display_error)?;
    let mut received = vec![0; D_BYTES - D_FIRST];
    socket.read_exact(&mut received).map_err(display_error)?;
    if received != payload[D_FIRST..] { return Err("phase 2 echo differs / duplicated bytes".to_owned()); }
    if case.close == CloseOrder::ClientFirst { socket.shutdown(Shutdown::Write).map_err(display_error)?; }
    match socket.read(&mut [0; 1]) {
        Ok(0) => {}
        Ok(_) => return Err("downlink trailing bytes / duplicate SOCKS reply".to_owned()),
        Err(error) => return Err(format!("downlink failed to end normally: {error}")),
    }
    if case.close == CloseOrder::TargetFirst { socket.shutdown(Shutdown::Write).map_err(display_error)?; }
    Ok(format!("success_us={success_us}|target_bytes_at_success={bytes_at_success}|application_up={D_BYTES}|application_down={D_BYTES}|banner_bytes={}|target_half_close_observed={}|socks_success_count=1", if case.banner { D_BANNER.len() } else { 0 }, case.close == CloseOrder::TargetFirst))
}

fn run_case(case: Case, binary: &Path, certs: &Path, directory: &Path) -> Result<(), String> {
    let peer = GoPeer::spawn(case, binary, certs, directory)?;
    #[cfg(feature = "transport-xhttp-h3")]
    let quic_peer = if case.transport.is_udp() { Some(PeerProbe::watch(peer.address).map_err(display_error)?) } else { None };
    let core = start_client(case, peer.address, certs)?;
    let control = core.control();
    let socks_addr = core.listener_addrs()[0];
    let target = Target::spawn(case)?;
    let target_addr = target.address;
    let exchange = exchange(case, socks_addr, &target);
    let natural_completion = if exchange.is_ok() { wait_socks_completion(&control) }
        else { Err("exchange failed before natural completion".to_owned()) };
    let remote_eof = if case.close == CloseOrder::ClientFirst && exchange.is_ok() {
        target.observed_eof.recv_timeout(D_IO).map_err(|error| format!("packet-up GET held the target past local EOF: {error}"))
    } else { Ok(()) };
    target.cleanup_phase.store(1, Ordering::Release);
    let core_report = core.shutdown().map_err(display_error);
    target.cleanup_phase.store(2, Ordering::Release);
    let peer_report = peer.shutdown();
    let target_report = target.shutdown();
    let rebind = (|| {
        assert_rebind(socks_addr, "Rust SOCKS")?;
        assert_rebind(target_addr, "duplex target")?;
        Ok::<(), String>(())
    })();
    #[cfg(feature = "transport-xhttp-h3")]
    let udp_rebound = quic_peer.as_ref().map(|probe| {
        let ports = probe.local_ports();
        if ports.is_empty() { return Err("no client UDP port observed".to_owned()); }
        for port in ports { udp_rebind((Ipv4Addr::UNSPECIFIED, port).into(), "Rust H3 client")?; }
        Ok(())
    }).transpose();
    let records = control.drain_native_raw_socks_sessions();
    let detail = format!("case={}\nexchange={exchange:?}\nnatural_completion={natural_completion:?}\ncore={core_report:?}\nrecords={records:?}\ngo={peer_report:?}\ntarget={target_report:?}\nrebind={rebind:?}\n", case.label());
    fs::write(directory.join("terminal.txt"), &detail).map_err(display_error)?;
    let exchange = exchange?;
    natural_completion?;
    remote_eof?;
    let report = core_report?;
    #[cfg(feature = "transport-xhttp-h3")]
    udp_rebound?;
    peer_report?;
    let target_report = target_report?;
    rebind?;
    let raw = report.native_raw_socks().ok_or("missing native owner")?;
    let [record] = records.as_slice() else { return Err(format!("unexpected completion records: {detail}")) };
    let counts = &record.report.counters;
    if !report.is_clean() || !raw.resource_cleanup_clean || raw.shutdown_bound_exceeded
        || raw.snapshot.accepted != 1 || raw.snapshot.reports_completed != 1 || raw.snapshot.directions_closed != 1
        || raw.snapshot.session_errors != 0 || raw.snapshot.task_panics != 0 || raw.snapshot.tasks_aborted != 0
        || raw.snapshot.active != 0 || raw.snapshot.handshakes != 0 || raw.snapshot.cancelled != 0
        || report.dispatcher().established() != 1 || record.report.close_error.is_some()
        || counts.uplink.committed_bytes != D_BYTES as u64
        || counts.downlink.committed_bytes != (D_BYTES + if case.banner { D_BANNER.len() } else { 0 }) as u64
        || counts.pipeline_bytes != counts.pipeline_committed || (case.pipelined && counts.pipeline_committed == 0)
        || !matches!(record.report.upload_end, Some(weneed_runtime::VlessRawUploadEnd::XhttpPacketUploadsDrained { .. }))
        || record.report.timings.downlink_eof.is_some() != (case.close == CloseOrder::TargetFirst)
        || !record.report.protocol_session_id.as_deref().is_some_and(|id| !id.is_empty()) || record.report.protocol_session_id_omitted
        || record.report.connect_reply != Some(weneed_socks_wire::SocksReplyCode::Succeeded)
    { return Err(format!("native SOCKS dispatch, bytes, or retirement failed: {detail}")); }
    if case.transport.is_udp() {
        #[cfg(feature = "transport-xhttp-h3")]
        if !raw.snapshot.quic.is_some_and(|q| q.clean() && q.connections_established >= 1) {
            return Err(format!("native H3 parents did not retire cleanly: {detail}"));
        }
    } else if !raw.xhttp_tcp_tasks.is_some_and(|tcp| tcp.started > 0 && tcp.started == tcp.joined && !tcp.failed) {
        return Err(format!("native XHTTP TCP workers did not retire cleanly: {detail}"));
    }
    println!("GO_DUPLEX|case={}|{exchange}|dispatch_calls=1|target_connections={}|target_payload_copies=1|target_uplink_terminal={}|target_uplink_terminal_phase={}|uplink_fin_available=false|socks_active=0|socks_pending=0|owned_go_remaining=0|tcp_rebind=true|status=pass", case.label(), target_report.connections, target_report.uplink_terminal, target_report.uplink_terminal_phase);
    Ok(())
}

fn wait_socks_completion(control: &CoreControl) -> Result<(), String> {
    let deadline = Instant::now() + D_IO;
    loop {
        let report = control.native_raw_socks_snapshot().ok_or("native SOCKS snapshot missing")?;
        if report.active == 0 && report.handshakes == 0 && report.reports_completed == 1 && report.tasks_joined == 1 { return Ok(()); }
        if report.session_errors != 0 || report.cancelled != 0 || report.task_panics != 0 || Instant::now() >= deadline {
            return Err(format!("native SOCKS natural completion failed: {report:?}"));
        }
        thread::sleep(POLL);
    }
}

fn udp_rebind(address: SocketAddr, owner: &str) -> Result<(), String> {
    UdpSocket::bind(address).map(drop).map_err(|error| format!("{owner} UDP {address} not released: {error}"))
}
