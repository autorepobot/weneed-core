// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::net::{
    Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener, TcpStream,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;

const INTEROP_UUID: &str = "c4f1f1c1-45f9-4cd1-b19c-b4e68dbab171";
const INTEROP_PEERS: [&str; 4] = ["xray", "v2fly", "sing-box", "mihomo"];
const INTEROP_SECURITIES: [&str; 3] = ["aes-128-gcm", "chacha20-poly1305", "auto"];
const INTEROP_STARTUP_BOUND: Duration = Duration::from_secs(10);

type InteropResult<T> = Result<T, String>;

fn interop_payload(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from(index.wrapping_mul(31).wrapping_add(7) & 0xff).unwrap())
        .collect()
}

fn interop_root() -> InteropResult<PathBuf> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .map_err(|error| format!("resolve workspace root: {error}"))
}

fn interop_binary(_root: &Path, peer: &str) -> PathBuf {
    let (env_key, default_bin) = match peer {
        "xray" => ("WENEED_XRAY_BIN", "xray"),
        "v2fly" => ("WENEED_V2FLY_BIN", "v2ray"),
        "sing-box" => ("WENEED_SING_BOX_BIN", "sing-box"),
        "mihomo" => ("WENEED_MIHOMO_BIN", "mihomo"),
        _ => unreachable!("fixed VMess peer"),
    };
    std::env::var_os(env_key).map_or_else(|| PathBuf::from(default_bin), PathBuf::from)
}

fn interop_version(root: &Path, peer: &str) -> Value {
    let binary = interop_binary(root, peer);
    let argument = if peer == "mihomo" { "-v" } else { "version" };
    match Command::new(&binary).arg(argument).output() {
        Ok(output) => {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            json!({
                "binary": binary,
                "status": output.status.code(),
                "output": text.trim(),
            })
        }
        Err(error) => json!({"binary": binary, "error": error.to_string()}),
    }
}

fn interop_peer_config(peer: &str, port: u16) -> (String, Vec<u8>) {
    if matches!(peer, "xray" | "v2fly") {
        let config = json!({
            "log": {"loglevel": "debug"},
            "inbounds": [{
                "tag": "vmess-local",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vmess",
                "settings": {"clients": [{"id": INTEROP_UUID, "alterId": 0}]},
                "streamSettings": {
                    "network": "tcp",
                    "security": "none",
                    "tcpSettings": {"header": {"type": "none"}},
                },
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "UseIP",
                    "finalRules": [{"action": "allow"}],
                },
            }],
        });
        return (
            "server.json".to_owned(),
            serde_json::to_vec_pretty(&config).expect("peer JSON"),
        );
    }
    if peer == "sing-box" {
        let config = json!({
            "log": {"level": "info", "timestamp": true},
            "inbounds": [{
                "type": "vmess",
                "tag": "vmess-local",
                "listen": "127.0.0.1",
                "listen_port": port,
                "users": [{"name": "test", "uuid": INTEROP_UUID, "alterId": 0}],
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
        });
        return (
            "server.json".to_owned(),
            serde_json::to_vec_pretty(&config).expect("peer JSON"),
        );
    }
    assert_eq!(peer, "mihomo");
    (
        "server.yaml".to_owned(),
        format!(
            "mode: rule\nlog-level: info\nlisteners:\n  - name: vmess-local\n    type: vmess\n    listen: 127.0.0.1\n    port: {port}\n    users:\n      - username: test\n        uuid: {INTEROP_UUID}\n        alterId: 0\nproxies: []\nrules:\n  - MATCH,DIRECT\n"
        )
        .into_bytes(),
    )
}

fn interop_client_config(peer_port: u16, security: &str) -> Value {
    interop_client_config_at("127.0.0.1", peer_port, security)
}

fn interop_client_config_at(address: &str, peer_port: u16, security: &str) -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10899},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "proxy",
            "protocol": "vmess",
            "server": {"address": address, "port": peer_port},
            "settings": {
                "uuid": INTEROP_UUID,
                "cipher": security,
            },
            "transport": {"type": "tcp"},
            "security": {"type": "none"},
        }],
        "route": {"rules": [], "final": "proxy"},
    })
}

#[derive(Clone, Default)]
struct InteropLocalhostResolver {
    calls: Arc<AtomicUsize>,
}

impl InteropLocalhostResolver {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Resolver for InteropLocalhostResolver {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if domain.as_str().eq_ignore_ascii_case("localhost") {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        } else {
            Err(ResolveError::failed(
                "external DNS is forbidden by the localhost interop resolver",
            ))
        }
    }
}

struct InteropPeerProcess {
    child: Child,
}

impl InteropPeerProcess {
    async fn wait_ready(&mut self, port: u16, log: &Path) -> InteropResult<()> {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let deadline = std::time::Instant::now() + INTEROP_STARTUP_BOUND;
        loop {
            if let Some(status) = self
                .child
                .try_wait()
                .map_err(|error| format!("poll peer process: {error}"))?
            {
                return Err(format!(
                    "peer exited before readiness ({status}): {}",
                    log.display()
                ));
            }
            if std::time::Instant::now() >= deadline {
                return Err(format!("peer listener timeout: {}", log.display()));
            }
            match TcpStream::connect_timeout(&address.into(), Duration::from_millis(100)) {
                Ok(stream) => {
                    let _ = stream.shutdown(Shutdown::Both);
                    return Ok(());
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    fn stop(&mut self) {
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
            }
        }
        let _ = self.child.wait();
    }
}

impl Drop for InteropPeerProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn interop_free_tcp_port() -> InteropResult<u16> {
    let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("reserve peer port: {error}"))?;
    Ok(listener
        .local_addr()
        .map_err(|error| format!("read peer port: {error}"))?
        .port())
}

async fn interop_start_peer(
    root: &Path,
    peer: &str,
    case: &Path,
    config: &Path,
    port: u16,
) -> InteropResult<InteropPeerProcess> {
    let log_path = case.join("server.log");
    let log = File::create(&log_path)
        .map_err(|error| format!("create {}: {error}", log_path.display()))?;
    let error_log = log
        .try_clone()
        .map_err(|error| format!("clone peer log handle: {error}"))?;
    let binary = interop_binary(root, peer);
    let mut command = Command::new(&binary);
    match peer {
        "xray" | "v2fly" => {
            command.arg("run").arg("-config").arg(config);
        }
        "sing-box" => {
            command.arg("run").arg("-c").arg(config);
        }
        "mihomo" => {
            command.arg("-f").arg(config).arg("-d").arg(case);
        }
        _ => unreachable!("fixed VMess peer"),
    }
    let child = command
        .current_dir(case)
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(error_log))
        .spawn()
        .map_err(|error| format!("start {}: {error}", binary.display()))?;
    let mut process = InteropPeerProcess { child };
    process.wait_ready(port, &log_path).await?;
    Ok(process)
}

struct InteropEcho {
    address: SocketAddrV4,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    task: Option<JoinHandle<InteropResult<()>>>,
}

impl InteropEcho {
    async fn bind() -> InteropResult<Self> {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| format!("bind UDP echo: {error}"))?;
        let SocketAddr::V4(address) = socket
            .local_addr()
            .map_err(|error| format!("read UDP echo address: {error}"))?
        else {
            return Err("UDP echo did not bind IPv4".to_owned());
        };
        let received = Arc::new(Mutex::new(Vec::new()));
        let task_received = Arc::clone(&received);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            loop {
                let (length, source) = socket
                    .recv_from(&mut buffer)
                    .await
                    .map_err(|error| format!("UDP echo receive: {error}"))?;
                task_received
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(buffer[..length].to_vec());
                socket
                    .send_to(&buffer[..length], source)
                    .await
                    .map_err(|error| format!("UDP echo send: {error}"))?;
            }
        });
        Ok(Self {
            address,
            received,
            task: Some(task),
        })
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.received
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    async fn stop(&mut self) -> InteropResult<()> {
        let Some(task) = self.task.take() else {
            return Ok(());
        };
        task.abort();
        match task.await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(format!("join UDP echo: {error}")),
        }
    }
}

impl Drop for InteropEcho {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn interop_recv_exact(reader: &mut TunUdpReader, expected: &[u8]) -> InteropResult<()> {
    match tokio::time::timeout(BOUND, reader.recv()).await {
        Ok(Ok(actual)) if actual == expected => Ok(()),
        Ok(Ok(actual)) => Err(format!(
            "payload mismatch: expected {} bytes, received {} bytes",
            expected.len(),
            actual.len()
        )),
        Ok(Err(error)) => Err(format!("receive VMess UDP: {error:?}")),
        Err(_) => Err(format!("receive {}-byte UDP echo timeout", expected.len())),
    }
}

struct InteropOutcome {
    common: InteropResult<()>,
    large: Option<InteropResult<()>>,
}

async fn interop_exchange(client: Value, echo: &InteropEcho) -> InteropOutcome {
    let bundle = bundle(
        client["outbound"].clone(),
        client["route"]["rules"].clone(),
        platform(),
    );
    interop_exchange_with_bundle(&bundle, echo, true).await
}

async fn interop_domain_exchange(
    client: Value,
    echo: &InteropEcho,
    resolver: InteropLocalhostResolver,
) -> InteropOutcome {
    let config = match parse_native_config_json(&client.to_string()) {
        Ok(config) => config,
        Err(error) => {
            return InteropOutcome {
                common: Err(format!("parse localhost client config: {error:?}")),
                large: None,
            };
        }
    };
    let bundle = match crate::tcp_outbound::raw::prepare(
        &config,
        resolver,
        FirstAddress,
        platform(),
        policy(),
        None,
        None,
    ) {
        Ok(bundle) => bundle,
        Err(error) => {
            return InteropOutcome {
                common: Err(format!("prepare localhost client config: {error:?}")),
                large: None,
            };
        }
    };
    interop_exchange_with_bundle(&bundle, echo, false).await
}

async fn interop_exchange_with_bundle(
    bundle: &crate::tcp_outbound::raw::RawDispatchBundle,
    echo: &InteropEcho,
    include_large: bool,
) -> InteropOutcome {
    let (mut reader, mut writer) = match open_result(bundle, echo.address).await {
        Ok(connection) => connection.split(),
        Err(error) => {
            return InteropOutcome {
                common: Err(format!("open VMess UDP: {error:?}")),
                large: None,
            };
        }
    };
    let payloads = [
        interop_payload(3),
        interop_payload(512),
        interop_payload(1400),
    ];
    let common = async {
        for payload in &payloads {
            writer
                .send(payload)
                .await
                .map_err(|error| format!("send {}-byte VMess UDP: {error:?}", payload.len()))?;
        }
        for payload in &payloads {
            interop_recv_exact(&mut reader, payload).await?;
        }
        let target = echo.received();
        if target != payloads {
            return Err(format!(
                "UDP target payload mismatch: received lengths {:?}",
                target.iter().map(Vec::len).collect::<Vec<_>>()
            ));
        }
        Ok(())
    }
    .await;
    if let Err(error) = common {
        return InteropOutcome {
            common: Err(error),
            large: None,
        };
    }
    if !include_large {
        return InteropOutcome {
            common: Ok(()),
            large: None,
        };
    }

    let large_payload = interop_payload(6000);
    let large = async {
        writer
            .send(&large_payload)
            .await
            .map_err(|error| format!("send 6000-byte VMess UDP: {error:?}"))?;
        interop_recv_exact(&mut reader, &large_payload).await?;
        let target = echo.received();
        if target.len() != 4 || target[3] != large_payload {
            return Err(format!(
                "6000-byte UDP target mismatch: received lengths {:?}",
                target.iter().map(Vec::len).collect::<Vec<_>>()
            ));
        }
        Ok(())
    }
    .await;
    InteropOutcome {
        common: Ok(()),
        large: Some(large),
    }
}

fn interop_outcome(result: &InteropResult<()>, observed: &[usize]) -> Value {
    match result {
        Ok(()) => json!({"valid": true, "observed_lengths": observed}),
        Err(error) => json!({"valid": false, "error": error}),
    }
}

fn interop_failed_case(peer: &str, security: &str, case: &Path, error: &str) -> Value {
    json!({
        "peer": peer,
        "security": security,
        "required_pass": false,
        "common": {"valid": false, "error": error},
        "large_6000": null,
        "case_directory": case,
    })
}

async fn interop_run_case_inner(
    root: &Path,
    peer: &str,
    security: &str,
    case: &Path,
) -> InteropResult<Value> {
    fs::create_dir_all(case).map_err(|error| format!("create case directory: {error}"))?;
    let peer_port = interop_free_tcp_port()?;
    let (config_name, config_bytes) = interop_peer_config(peer, peer_port);
    let server_config = case.join(config_name);
    fs::write(&server_config, config_bytes)
        .map_err(|error| format!("write {}: {error}", server_config.display()))?;
    let client = interop_client_config(peer_port, security);
    let client_config = case.join("client.json");
    fs::write(
        &client_config,
        serde_json::to_vec_pretty(&client).expect("client JSON"),
    )
    .map_err(|error| format!("write {}: {error}", client_config.display()))?;
    let server = interop_start_peer(root, peer, case, &server_config, peer_port).await?;
    let server_pid = server.child.id();
    let mut echo = InteropEcho::bind().await?;
    let mut outcome = interop_exchange(client, &echo).await;
    let target_lengths = echo.received().iter().map(Vec::len).collect::<Vec<_>>();
    if let Err(error) = echo.stop().await
        && outcome.common.is_ok()
    {
        outcome.common = Err(error);
    }
    drop(server);

    let large_required = peer != "v2fly";
    let large = outcome.large.as_ref().map_or_else(
        || {
            json!({
                "valid": false,
                "required": large_required,
                "diagnostic_only": !large_required,
                "error": "not run because common datagrams failed",
            })
        },
        |result| {
            let mut value = interop_outcome(result, &[6000]);
            value["required"] = Value::Bool(large_required);
            value["diagnostic_only"] = Value::Bool(!large_required);
            value
        },
    );
    let required_pass = outcome.common.is_ok()
        && (!large_required || outcome.large.as_ref().is_some_and(Result::is_ok));
    Ok(json!({
        "peer": peer,
        "security": security,
        "required_pass": required_pass,
        "common": interop_outcome(&outcome.common, &[3, 512, 1400]),
        "large_6000": large,
        "target_received_lengths": target_lengths,
        "server_pid": server_pid,
        "server_config": server_config,
        "client_config": client_config,
        "server_log": case.join("server.log"),
        "case_directory": case,
    }))
}

async fn interop_run_case(root: &Path, peer: &str, security: &str, run: &Path) -> Value {
    let case = run.join(format!("{peer}-{security}"));
    match interop_run_case_inner(root, peer, security, &case).await {
        Ok(result) => result,
        Err(error) => interop_failed_case(peer, security, &case, &error),
    }
}

fn interop_write_summary(
    run: &Path,
    versions: &Value,
    cases: &[Value],
    complete: bool,
) -> InteropResult<()> {
    let required_pass = cases.iter().all(|case| {
        case.get("required_pass")
            .and_then(Value::as_bool)
            .is_some_and(|valid| valid)
    });
    let summary = json!({
        "complete": complete,
        "required_pass": required_pass,
        "v2fly_6000": "diagnostic_only_not_required_for_pass",
        "versions": versions,
        "cases": cases,
    });
    fs::write(
        run.join("results.json"),
        serde_json::to_vec_pretty(&summary).expect("summary JSON"),
    )
    .map_err(|error| format!("write interop summary: {error}"))
}

#[tokio::test]
async fn vmess_real_peer_udp_interop() {
    if std::env::var("VMESS_INTEROP").ok().as_deref() != Some("1") {
        eprintln!("skipping real VMess UDP peers; set VMESS_INTEROP=1 to enable");
        return;
    }
    let root = interop_root().expect("workspace root");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("evidence timestamp")
        .as_nanos();
    let run = root
        .join("delivery/evidence/rust-udp")
        .join(format!("run-{unique}-{}", std::process::id()));
    fs::create_dir_all(&run).expect("create interop evidence directory");
    let mut versions = json!({});
    for peer in INTEROP_PEERS {
        versions[peer] = interop_version(&root, peer);
    }
    let mut cases = Vec::new();
    interop_write_summary(&run, &versions, &cases, false).expect("write initial summary");
    let mut failures = Vec::new();
    for peer in INTEROP_PEERS {
        for security in INTEROP_SECURITIES {
            let result = interop_run_case(&root, peer, security, &run).await;
            let required_pass = result["required_pass"].as_bool().unwrap_or(false);
            println!(
                "VMess UDP {peer} {security}: required_pass={required_pass}, large_6000={}",
                result["large_6000"]
            );
            if !required_pass {
                failures.push(format!("{peer}/{security}"));
            }
            cases.push(result);
            interop_write_summary(&run, &versions, &cases, false).expect("write progress summary");
        }
    }
    interop_write_summary(&run, &versions, &cases, true).expect("write final summary");
    println!("VMess UDP evidence: {}", run.display());
    assert!(
        failures.is_empty(),
        "required VMess UDP cases failed: {}; evidence: {}",
        failures.join(", "),
        run.display()
    );
}

async fn interop_run_domain_case_inner(root: &Path, run: &Path) -> InteropResult<Value> {
    let case = run.join("xray-aes-128-gcm-localhost");
    fs::create_dir_all(&case).map_err(|error| format!("create domain case: {error}"))?;
    let peer_port = interop_free_tcp_port()?;
    let (config_name, config_bytes) = interop_peer_config("xray", peer_port);
    let server_config = case.join(config_name);
    fs::write(&server_config, config_bytes)
        .map_err(|error| format!("write {}: {error}", server_config.display()))?;
    let client = interop_client_config_at("localhost", peer_port, "aes-128-gcm");
    let client_config = case.join("client.json");
    fs::write(
        &client_config,
        serde_json::to_vec_pretty(&client).expect("domain client JSON"),
    )
    .map_err(|error| format!("write {}: {error}", client_config.display()))?;
    let server = interop_start_peer(root, "xray", &case, &server_config, peer_port).await?;
    let server_pid = server.child.id();
    let mut echo = InteropEcho::bind().await?;
    let resolver = InteropLocalhostResolver::default();
    let mut outcome = interop_domain_exchange(client, &echo, resolver.clone()).await;
    let resolver_calls = resolver.calls();
    let target_lengths = echo.received().iter().map(Vec::len).collect::<Vec<_>>();
    if let Err(error) = echo.stop().await
        && outcome.common.is_ok()
    {
        outcome.common = Err(error);
    }
    drop(server);
    if resolver_calls == 0 && outcome.common.is_ok() {
        outcome.common = Err("localhost resolver was not queried".to_owned());
    }
    let required_pass = outcome.common.is_ok() && resolver_calls > 0;
    Ok(json!({
        "peer": "xray",
        "security": "aes-128-gcm",
        "physical_address": "localhost",
        "server_listen": "127.0.0.1",
        "resolution": "resolve_async_scoped",
        "localhost_resolver_calls": resolver_calls,
        "required_pass": required_pass,
        "common": interop_outcome(&outcome.common, &[3, 512, 1400]),
        "target_received_lengths": target_lengths,
        "server_pid": server_pid,
        "server_config": server_config,
        "client_config": client_config,
        "server_log": case.join("server.log"),
        "case_directory": case,
    }))
}

async fn interop_run_domain_case(root: &Path, run: &Path) -> Value {
    match interop_run_domain_case_inner(root, run).await {
        Ok(result) => result,
        Err(error) => {
            let case = run.join("xray-aes-128-gcm-localhost");
            let mut result = interop_failed_case("xray", "aes-128-gcm", &case, &error);
            result["physical_address"] = Value::String("localhost".to_owned());
            result["server_listen"] = Value::String("127.0.0.1".to_owned());
            result["localhost_resolver_calls"] = Value::from(0);
            result
        }
    }
}

#[tokio::test]
async fn vmess_real_domain_peer_udp_interop() {
    if std::env::var("VMESS_INTEROP").ok().as_deref() != Some("1") {
        eprintln!("skipping real VMess UDP domain peer; set VMESS_INTEROP=1 to enable");
        return;
    }
    let root = interop_root().expect("workspace root");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("domain evidence timestamp")
        .as_nanos();
    let run = root
        .join("delivery/evidence/rust-udp-domain")
        .join(format!("run-{unique}-{}", std::process::id()));
    fs::create_dir_all(&run).expect("create domain interop evidence directory");
    let version = interop_version(&root, "xray");
    fs::write(
        run.join("results.json"),
        serde_json::to_vec_pretty(&json!({
            "complete": false,
            "required_pass": false,
            "physical_address": "localhost",
            "versions": {"xray": version},
            "case": null,
        }))
        .expect("initial domain summary"),
    )
    .expect("write initial domain summary");
    let result = interop_run_domain_case(&root, &run).await;
    let required_pass = result["required_pass"].as_bool().unwrap_or(false);
    let summary = json!({
        "complete": true,
        "required_pass": required_pass,
        "physical_address": "localhost",
        "server_listen": "127.0.0.1",
        "external_dns": false,
        "versions": {"xray": interop_version(&root, "xray")},
        "case": result,
    });
    fs::write(
        run.join("results.json"),
        serde_json::to_vec_pretty(&summary).expect("domain summary JSON"),
    )
    .expect("write final domain summary");
    println!(
        "VMess UDP domain xray aes-128-gcm: required_pass={required_pass}, resolver_calls={}, evidence={}",
        summary["case"]["localhost_resolver_calls"],
        run.display()
    );
    assert!(
        required_pass,
        "localhost VMess UDP case failed; evidence: {}",
        run.display()
    );
}
