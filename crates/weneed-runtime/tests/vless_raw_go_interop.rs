#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One registered local Go peer and one raw Core per explicitly selected run.
use weneed_runtime as runtime_api;
#[allow(
    dead_code,
    reason = "Reuse the existing fixed-peer identity and process owner; H2-specific helpers are not invoked"
)]
#[path = "h2_native_go_interop/fixture.rs"]
mod fixed;
use runtime_api::*;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::FirstAddress;

const IO: Duration = Duration::from_secs(15);
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const UP: &[u8] = b"raw-core-uplink-exact";
const DOWN: &[u8] = b"raw-target-downlink-exact";
const BIG_LEN: usize = 4096;
fn big_pattern(len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len + 4);
    let mut x: u32 = 0x2468_ace1;
    while v.len() < len {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}
fn fixed_sha256(input: &str) -> String {
    use std::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        let _ = write!(out, "{b:02x}");
    }
    out
}
fn save(path: &Path, value: &Value) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(err)?;
    f.write_all(serde_json::to_string_pretty(value).map_err(err)?.as_bytes())
        .map_err(err)
}
fn selected(name: &str, choices: &[&str]) -> Result<String, String> {
    let value = std::env::var(name).map_err(err)?;
    if !choices.contains(&value.as_str()) {
        return Err(format!("{name} outside registered choices"));
    }
    Ok(value)
}

struct Target {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    owner: Option<JoinHandle<Result<Value, String>>>,
}
impl Target {
    fn start(mode: String, path: PathBuf) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
        let address = listener.local_addr().map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let task_stop = Arc::clone(&stop);
        let owner = thread::spawn(move || {
            let started = Instant::now();
            let mut observed = json!({"role":"target","mode":mode,"uplink_bytes":0,"target_read_eof":false,"target_write_shutdown":false});
            let result = (|| -> Result<(), String> {
                let mut socket =
                    fixed::accept_with_deadline(&listener, IO, &task_stop).map_err(err)?;
                socket.set_nonblocking(false).map_err(err)?;
                socket
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .map_err(err)?;
                socket.set_write_timeout(Some(IO)).map_err(err)?;
                let deadline = Instant::now() + IO;
                if mode == "big-download" {
                    let big = big_pattern(BIG_LEN);
                    socket.write_all(&big).map_err(err)?;
                    socket.shutdown(Shutdown::Write).map_err(err)?;
                    observed["target_write_shutdown"] = json!(true);
                }
                if mode == "download-half" || mode == "server-first" {
                    socket.write_all(DOWN).map_err(err)?;
                    if mode == "download-half" {
                        socket.shutdown(Shutdown::Write).map_err(err)?;
                        observed["target_write_shutdown"] = json!(true);
                    }
                }
                let mut uplink = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    if task_stop.load(Ordering::Acquire) {
                        return Err("target explicitly cancelled".to_owned());
                    }
                    if Instant::now() >= deadline {
                        return Err("target IO deadline".to_owned());
                    }
                    if matches!(mode.as_str(), "basic" | "server-first" | "pipeline")
                        && uplink.len() == UP.len()
                    {
                        break;
                    }
                    match socket.read(&mut buffer) {
                        Ok(0) => {
                            observed["target_read_eof"] = json!(true);
                            observed["target_eof_us"] = json!(started.elapsed().as_micros());
                            break;
                        }
                        Ok(n) => {
                            uplink.extend_from_slice(&buffer[..n]);
                            observed["uplink_bytes"] = json!(uplink.len());
                            if uplink.len() > UP.len() {
                                return Err("excess or repeated target data".to_owned());
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(e) => return Err(err(e)),
                    }
                }
                if uplink != UP {
                    return Err("target data mismatch".to_owned());
                }
                if !matches!(mode.as_str(), "download-half" | "server-first") {
                    socket.write_all(DOWN).map_err(err)?;
                }
                if mode != "download-half" {
                    socket.shutdown(Shutdown::Write).map_err(err)?;
                    observed["target_write_shutdown"] = json!(true);
                }
                observed["exact_data"] = json!(true);
                Ok(())
            })();
            observed["elapsed_us"] = json!(started.elapsed().as_micros());
            observed["valid"] = json!(result.is_ok());
            observed["error"] = json!(result.as_ref().err());
            save(&path, &observed)?;
            result?;
            Ok(observed)
        });
        Ok(Self {
            address,
            stop,
            owner: Some(owner),
        })
    }
    fn join(&mut self) -> Result<Value, String> {
        self.owner
            .take()
            .ok_or("target already joined")?
            .join()
            .map_err(|_| "target panic".to_owned())?
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.owner.is_some() {
            let _joined = self.join();
        }
    }
}

fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(20);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    CoreHostPolicy::new(
        1,
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap(),
        poll,
        poll,
        Duration::from_secs(15),
    )
    .unwrap()
}
fn security_inputs() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<rustls::RootCertStore>();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let poll = Duration::from_millis(20);
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(30),
        Duration::from_secs(10),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}
fn client(
    socks: SocketAddr,
    server: SocketAddr,
    security: &str,
    body: &str,
    encryption: Option<&Value>,
) -> Value {
    let mut config: Value =
        serde_json::from_str(&fixed::client_json("stream-one", socks, server)).unwrap();
    if body == "vision" {
        config["outbound"][0]["settings"]["flow"] = json!("vision");
    }
    if body == "encryption" {
        config["outbound"][0]["settings"]["encryption"] = encryption
            .expect("encryption body carries its client settings")
            .clone();
    }
    config["outbound"][0]["transport"] = json!({"type":"tcp"});
    if security == "plain" {
        config["outbound"][0]["security"] = json!({"type":"none"});
    }
    config
}
fn server(
    address: SocketAddr,
    observation: SocketAddr,
    security: &str,
    body: &str,
    decryption: Option<&str>,
) -> Value {
    let mut stream = json!({"network":"tcp","security":"none"});
    if security == "reality" {
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({"target":observation.to_string(),"serverNames":["www.microsoft.com"],"privateKey":"EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg","shortIds":["1020304050607080"]});
    }
    let flow = if body == "vision" { "xtls-rprx-vision" } else { "" };
    let decryption = decryption.unwrap_or("none");
    json!({"log":{"loglevel":"info"},"inbounds":[{"tag":"raw-peer","listen":"127.0.0.1","port":address.port(),"protocol":"vless","settings":{"clients":[{"id":UUID,"flow":flow}],"decryption":decryption},"streamSettings":stream}],"dns":{"hosts":{"target.raw.test":"127.0.0.1"}},"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP","finalRules":[{"action":"allow"}]}}]})
}
fn connect(
    core: &CoreInstance,
    target: SocketAddr,
    kind: &str,
    pipeline: &[u8],
) -> Result<TcpStream, String> {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], IO).map_err(err)?;
    socket.set_read_timeout(Some(IO)).map_err(err)?;
    socket.set_write_timeout(Some(IO)).map_err(err)?;
    socket.write_all(&[5, 1, 0]).map_err(err)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(err)?;
    if method != [5, 0] {
        return Err("SOCKS method".to_owned());
    }
    let mut request = vec![5, 1, 0];
    if kind == "domain" {
        request.extend_from_slice(&[3, 15]);
        request.extend_from_slice(b"target.raw.test");
    } else {
        request.extend_from_slice(&[1, 127, 0, 0, 1]);
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).map_err(err)?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).map_err(err)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!("SOCKS reply {reply:?}"));
    }
    Ok(socket)
}
struct GoOwners {
    target: Target,
    peer_owner: fixed::ManagedXray,
    observation: Option<fixed::ObservationTarget>,
    peer: String,
    body: String,
    security: String,
    encryption_client: Option<Value>,
    target_kind: String,
    mode: String,
    execution: String,
    directory: PathBuf,
    server_addr: SocketAddr,
}
/// Per-run X25519 fixture keypair for encryption cells (redacted hashes are
/// recorded in case.json; values live only in the case directory configs).
fn encryption_strings(body: &str) -> Result<(Option<Value>, Option<String>), String> {
    use aws_lc_rs::rand::SecureRandom as _;
    if body != "encryption" {
        return Ok((None, None));
    }
    let mut secret = [0u8; 32];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| "fixture entropy unavailable".to_owned())?;
    let public = weneed_vless_encryption::x25519_public_key(&secret).map_err(err)?;
    Ok((
        Some(json!({
            "scheme": "mlkem768x25519plus",
            "mode": "random",
            "rtt": "0rtt",
            "publicKeys": [base64url_nopad(&public)],
            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
        })),
        Some(format!(
            "mlkem768x25519plus.random.60s.100-35-35.{}",
            base64url_nopad(&secret)
        )),
    ))
}
fn prepare_case() -> Result<GoOwners, String> {
    let peer = selected("WENEED_RAW_PEER", &["xray"])?;
    let security = selected("WENEED_RAW_SECURITY", &["plain", "reality"])?;
    let target_kind = selected("WENEED_RAW_TARGET", &["ipv4", "domain"])?;
    let mode = selected(
        "WENEED_RAW_MODE",
        &[
            "basic",
            "server-first",
            "pipeline",
            "upload-half",
            "download-half",
            "big-download",
        ],
    )?;
    let execution = selected(
        "WENEED_RAW_EXECUTION",
        &["native-core", "direct-codec-reference"],
    )?;
    let body = selected("WENEED_RAW_BODY", &["none", "vision", "encryption"])?;
    if matches!(body.as_str(), "vision" | "encryption") && execution != "native-core" {
        return Err(format!("{body} body requires native-core execution"));
    }
    let (encryption_client, decryption_server) = encryption_strings(&body)?;
    if execution == "direct-codec-reference" && (security != "plain" || mode != "upload-half") {
        return Err("direct reference is limited to plaintext upload-half diagnosis".to_owned());
    }
    let directory =
        PathBuf::from(std::env::var_os("WENEED_RAW_CASE_DIR").ok_or("case directory required")?);
    fs::create_dir(&directory).map_err(err)?;
    let (binary, hash) = fixed::registered_peer(fixed::Peer::Xray)?;
    save(
        &directory.join("case.json"),
        &json!({"peer":peer,"body":body,"security":security,"encryption_client_sha256":encryption_client.as_ref().map(|v|fixed_sha256(&v.to_string())),"decryption_server_sha256":decryption_server.as_ref().map(|s|fixed_sha256(s)),"target_kind":target_kind,"mode":mode,"execution":execution,"peer_path":binary,"peer_sha256":hash,"source":std::env::var("WENEED_RAW_SOURCE").map_err(err)?,"formal":std::env::var("WENEED_RAW_FORMAL").as_deref()==Ok("1"),"expected_uplink":UP.len(),"expected_downlink":DOWN.len()}),
    )?;
    let observation = if security == "reality" {
        Some(fixed::ObservationTarget::spawn()?)
    } else {
        None
    };
    let observation_address = observation
        .as_ref()
        .map_or(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), |o| o.address);
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(err)?;
    let server_addr = reservation.local_addr().map_err(err)?;
    let config_path = directory.join("server.json");
    save(
        &config_path,
        &server(server_addr, observation_address, &security, &body, decryption_server.as_deref()),
    )?;
    let mut preflight = fixed::ManagedXray::spawn(
        &binary,
        &config_path,
        directory.join("preflight.log"),
        directory.join("preflight-process.txt"),
        true,
    )?;
    if !preflight.wait_for_exit(IO)?.success() {
        return Err("fixed Go config preflight failed".to_owned());
    }
    drop(reservation);
    let mut peer_owner = fixed::ManagedXray::spawn(
        &binary,
        &config_path,
        directory.join("server.log"),
        directory.join("server-process.txt"),
        false,
    )?;
    fixed::wait_for_server_ready(server_addr, &mut peer_owner)?;
    let target = Target::start(mode.clone(), directory.join("target.json"))?;
    Ok(GoOwners {
        target,
        peer_owner,
        observation,
        peer,
        body,
        security,
        encryption_client,
        target_kind,
        mode,
        execution,
        directory,
        server_addr,
    })
}
fn run() -> Result<(), String> {
    let GoOwners {
        mut target,
        mut peer_owner,
        observation,
        peer,
        body,
        security,
        encryption_client,
        target_kind,
        mode,
        execution,
        directory,
        server_addr,
    } = prepare_case()?;
    if execution == "direct-codec-reference" {
        return direct_reference(
            server_addr,
            &target_kind,
            &mut target,
            &mut peer_owner,
            &directory,
        );
    }
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(err)?;
    let socks_addr = reservation.local_addr().map_err(err)?;
    let config = client(socks_addr, server_addr, &security, &body, encryption_client.as_ref());
    save(&directory.join("client.json"), &config)?;
    let plan = parse_native_config_json(&config.to_string()).map_err(err)?;
    let purpose = if security == "plain" {
        PlatformNetworkPurpose::VlessRawTcp
    } else {
        PlatformNetworkPurpose::RealityTcp
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(purpose),
    );
    let mut builder =
        CoreInstanceBuilder::new(plan, fixed::NeverResolver, FirstAddress, platform, policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
    if security == "reality" {
        builder = builder.with_vless_client(security_inputs());
    }
    let prepared = builder.prepare().map_err(err)?;
    drop(reservation);
    let core = prepared.start().map_err(err)?;
    let control = core.control();
    let exchange = exchange(&core, target.address, &target_kind, &mode);
    let target_result = target.join();
    let deadline = Instant::now() + IO;
    while control
        .native_raw_socks_snapshot()
        .is_some_and(|s| s.tasks_joined < 1)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    let core_report = core.shutdown().map_err(err)?;
    let records = control.drain_native_raw_socks_sessions();
    let raw_terminal = core_report
        .native_raw_socks()
        .ok_or("raw terminal report missing")?;
    let session_facts=records.first().map(|r|json!({"payload_read_bytes":r.report.io.payload_read_bytes,"payload_write_accepted_bytes":r.report.io.payload_write_accepted_bytes,"response_validated":r.report.io.response_validated_at.is_some(),"first_failure":r.report.io.first_failure.map(|f|format!("{:?}",f.kind))}));
    save(
        &directory.join("core.json"),
        &json!({"report":format!("{core_report:?}"),"records":format!("{records:?}"),"exchange_valid":exchange.is_ok(),"exchange_error":exchange.as_ref().err(),"target_valid":target_result.is_ok(),"target_error":target_result.as_ref().err(),"resource_cleanup_clean":raw_terminal.resource_cleanup_clean,"core_cleanup_failures":core_report.cleanup_failures().len(),"sessions":records.len(),"session_facts":session_facts}),
    )?;
    // Application and Core termination are established before controlled peer stop.
    let peer_exit = peer_owner.terminate()?;
    let observation_report = match observation {
        Some(o) => Some(o.shutdown()?),
        None => None,
    };
    save(
        &directory.join("owners.json"),
        &json!({"peer_controlled_stop":true,"peer_exit":peer_exit.code(),"observation":format!("{observation_report:?}"),"core_cleanup_failures":format!("{:?}",core_report.cleanup_failures())}),
    )?;
    exchange?;
    target_result?;
    let raw = core_report
        .native_raw_socks()
        .ok_or("raw terminal report missing")?;
    if !raw.clean || !core_report.cleanup_failures().is_empty() || records.len() != 1 {
        return Err("raw Core terminal predicate failed".to_owned());
    }
    if records[0].report.io.response_validated_at.is_none() {
        return Err("response validation missing".to_owned());
    }
    if security == "reality" && records[0].report.io.authenticated_at.is_none() {
        return Err("Reality authentication missing".to_owned());
    }
    fixed::assert_rebind(socks_addr, "raw Core")?;
    fixed::assert_rebind(server_addr, "fixed Go")?;
    save(
        &directory.join("result.json"),
        &json!({"valid":true,"peer":peer,"body":body,"security":security,"target":target_kind,"mode":mode,"sessions":1,"raw_resources_clean":true}),
    )?;
    Ok(())
}
fn exchange(
    core: &CoreInstance,
    target: SocketAddr,
    target_kind: &str,
    mode: &str,
) -> Result<(), String> {
    let mut socket = connect(
        core,
        target,
        target_kind,
        if mode == "pipeline" { UP } else { &[] },
    )?;
    if matches!(mode, "basic" | "server-first" | "pipeline") {
        if mode == "basic" {
            socket.write_all(UP).map_err(err)?;
        }
        let mut bytes = vec![0; DOWN.len()];
        socket.read_exact(&mut bytes).map_err(err)?;
        if bytes != DOWN {
            return Err("downlink data mismatch".to_owned());
        }
        if mode == "server-first" {
            socket.write_all(UP).map_err(err)?;
        }
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut extra = Vec::new();
        socket.read_to_end(&mut extra).map_err(err)?;
        if !extra.is_empty() {
            return Err("unexpected extra downlink".to_owned());
        }
        return Ok(());
    }
    if mode == "big-download" {
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).map_err(err)?;
        if bytes != big_pattern(BIG_LEN) {
            return Err(format!("big-download mismatch: {} bytes", bytes.len()));
        }
        socket.write_all(UP).map_err(err)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
    } else if mode == "download-half" {
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).map_err(err)?;
        if bytes != DOWN {
            return Err("download-half data mismatch".to_owned());
        }
        socket.write_all(UP).map_err(err)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
    } else {
        socket.write_all(UP).map_err(err)?;
        if mode == "upload-half" {
            socket.shutdown(Shutdown::Write).map_err(err)?;
        }
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).map_err(err)?;
        if bytes != DOWN {
            return Err("downlink data mismatch".to_owned());
        }
        if mode == "basic" {
            socket.shutdown(Shutdown::Write).map_err(err)?;
        }
    }
    Ok(())
}
fn direct_reference(
    server: SocketAddr,
    target_kind: &str,
    target: &mut Target,
    peer: &mut fixed::ManagedXray,
    directory: &Path,
) -> Result<(), String> {
    let core_plan = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"proxy","protocol":"vless","server":{{"address":"127.0.0.1","port":{}}},"settings":{{"uuid":"{UUID}"}}}}],"route":{{"final":"proxy"}}}}"#,
        server.port()
    ))
    .map_err(err)?;
    let OutboundProtocolPlan::Vless(plan) = core_plan.outbounds()[0].protocol() else {
        return Err("expected VLESS outbound plan".to_owned());
    };
    let runtime = PlainVlessOutboundRuntime::from_plan(plan).map_err(err)?;
    let socket = TcpStream::connect_timeout(&server, IO).map_err(err)?;
    socket.set_read_timeout(Some(IO)).map_err(err)?;
    socket.set_write_timeout(Some(IO)).map_err(err)?;
    // A fixture-only control handle, held and dropped in this bounded scope.
    // This reference does not create a Sync raw Core or a performance baseline.
    let shutdown = socket.try_clone().map_err(err)?;
    let address = if target_kind == "domain" {
        weneed_vless_wire::Address::Domain("target.raw.test".to_owned())
    } else {
        weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST)
    };
    let mut pending = runtime
        .send_request(
            socket,
            weneed_vless_wire::Destination {
                address,
                port: target.address.port(),
            },
        )
        .map_err(err)?;
    pending.write_all(UP).map_err(err)?;
    pending.flush().map_err(err)?;
    shutdown.shutdown(Shutdown::Write).map_err(err)?;
    let mut down = Vec::new();
    let exchange = (|| -> Result<(), String> {
        let mut stream = pending.read_response().map_err(err)?;
        stream.read_to_end(&mut down).map_err(err)?;
        if down != DOWN {
            return Err("direct reference downlink mismatch after upload EOF".to_owned());
        }
        Ok(())
    })();
    drop(shutdown);
    let target_result = target.join();
    let exit = peer.terminate()?;
    save(
        &directory.join("reference.json"),
        &json!({"execution":"original blocking VLESS codec directly over TCP; no Native/SOCKS","downlink_bytes":down.len(),"downlink":down,"exchange_valid":exchange.is_ok(),"exchange_error":exchange.as_ref().err(),"target_valid":target_result.is_ok(),"target_error":target_result.as_ref().err(),"peer_controlled_stop":true,"peer_exit":exit.code()}),
    )?;
    exchange?;
    target_result?;
    Ok(())
}
#[test]
#[ignore = "fixed registered Go EXE and local capability pilot selected by the raw runner"]
fn registered_go_raw_capability() {
    run().unwrap_or_else(|e| panic!("{e}"));
}
