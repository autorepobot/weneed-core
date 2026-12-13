// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only local credentials, real Core owners, fixed Go owner, and bounded application peer.
use super::{fixed, runtime_api::*};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

pub(super) const IO: Duration = Duration::from_secs(15);
pub(super) const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
pub(super) const UP: &[u8] = b"raw-tls-uplink-exact-20260927";
pub(super) const DOWN: &[u8] = b"raw-tls-downlink-exact-20260927";
const ACK: &[u8] = b"target-confirmed-exact-uplink";
const DELAY: Duration = Duration::from_millis(1200);

pub(super) fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}
pub(super) fn save(path: &Path, value: &Value) -> Result<(), String> {
    fs::write(path, serde_json::to_vec_pretty(value).map_err(err)?).map_err(err)
}
pub(super) fn listener() -> Result<(TcpListener, SocketAddr), String> {
    let listener = weneed_protocols::test_ports::reserve_v4_tcp().map_err(err)?;
    let address = listener.local_addr().map_err(err)?;
    Ok((listener, address))
}
pub(super) fn bound(socket: &TcpStream) -> Result<(), String> {
    socket.set_nonblocking(false).map_err(err)?;
    socket.set_read_timeout(Some(IO)).map_err(err)?;
    socket.set_write_timeout(Some(IO)).map_err(err)
}
pub(super) fn accept(listener: &TcpListener) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).map_err(err)?;
    let deadline = Instant::now() + IO;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                bound(&socket)?;
                return Ok(socket);
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(err(error)),
        }
    }
}
pub(super) fn write_pem(path: &Path, label: &str, der: &[u8]) -> Result<(), String> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = format!("-----BEGIN {label}-----\n");
    for chunk in der.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(a >> 2)]));
        output.push(char::from(TABLE[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 {
            char::from(TABLE[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(TABLE[usize::from(c & 63)])
        } else {
            '='
        });
    }
    output.push_str("\n-----END ");
    output.push_str(label);
    output.push_str("-----\n");
    fs::write(path, output).map_err(err)
}

pub(super) struct Material {
    pub root: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub root_der: Vec<u8>,
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}
impl Material {
    pub fn generate(directory: &Path) -> Result<Self, String> {
        Self::generate_variant(directory, "valid")
    }
    pub fn generate_variant(directory: &Path, variant: &str) -> Result<Self, String> {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, KeyUsagePurpose, date_time_ymd,
        };
        let directory = directory.join("test-only-material");
        fs::create_dir(&directory).map_err(err)?;
        let mut ca = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca.not_before = date_time_ymd(2020, 1, 1);
        ca.not_after = date_time_ymd(2040, 1, 1);
        let issuer =
            CertifiedIssuer::self_signed(ca, KeyPair::generate().map_err(err)?).map_err(err)?;
        let mut leaf = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .map_err(err)?;
        let (before, after) = match variant {
            "valid" => (2020, 2040),
            "expired" => (2010, 2011),
            "future" => (2040, 2041),
            _ => return Err("unknown test certificate variant".to_owned()),
        };
        leaf.not_before = date_time_ymd(before, 1, 1);
        leaf.not_after = date_time_ymd(after, 1, 1);
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().map_err(err)?;
        let leaf = leaf.signed_by(&leaf_key, &issuer).map_err(err)?;
        let material = Self {
            root: directory.join("root.pem"),
            cert: directory.join("leaf.pem"),
            key: directory.join("leaf-key.pem"),
            root_der: issuer.der().to_vec(),
            cert_der: leaf.der().to_vec(),
            key_der: leaf_key.serialize_der(),
        };
        write_pem(&material.root, "CERTIFICATE", &material.root_der)?;
        write_pem(&material.cert, "CERTIFICATE", &material.cert_der)?;
        write_pem(&material.key, "PRIVATE KEY", &material.key_der)?;
        save(
            &directory.join("public-identity.json"),
            &json!({"test_only":true,"not_before_year":before,"not_after_year":after,"dns_san":"localhost","ip_san":"127.0.0.1","root_sha256":sha256(&material.root_der),"leaf_sha256":sha256(&material.cert_der)}),
        )?;
        Ok(material)
    }
}
pub(super) fn sha256(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 15)]));
    }
    output
}
pub(super) fn client_config(socks: SocketAddr, server: SocketAddr, material: &Material) -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "socks",
            "listen": {"address": "127.0.0.1", "port": socks.port()},
            "protocol": "socks",
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "raw",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": server.port()},
            "settings": {"uuid": UUID},
            "transport": {"type": "tcp"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "localhost",
                    "alpn": [],
                    "trust": {"caCertFiles": [material.root]},
                    "minVersion": "1.3",
                    "maxVersion": "1.3"
                }
            }
        }],
        "route": {"final": "raw"}
    })
}
pub(super) fn server_config(server: SocketAddr, material: &Material) -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "raw-server",
            "listen": {"address": "127.0.0.1", "port": server.port()},
            "protocol": "vless",
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {"type": "tcp"},
            "security": {
                "type": "tls",
                "settings": {
                    "alpn": [],
                    "certificates": [{"certFile": material.cert, "keyFile": material.key}],
                    "minVersion": "1.3",
                    "maxVersion": "1.3"
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
}
pub(super) fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
}
pub(super) struct CoreOwner {
    pub core: Option<CoreInstance>,
    pub address: SocketAddr,
    pub control: CoreControl,
    pub resolver_queries: Arc<Mutex<Vec<String>>>,
}
impl CoreOwner {
    pub fn start(config: &Value, server: bool) -> Result<Self, String> {
        let resolver_queries = Arc::new(Mutex::new(Vec::new()));
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none()
                .with(PlatformNetworkPurpose::VlessRawTcp)
                .with(PlatformNetworkPurpose::FreedomTcp)
                .with(PlatformNetworkPurpose::DnsClassicUdp)
                .with(PlatformNetworkPurpose::DnsTcp),
        );
        let plan = parse_native_config_json(&config.to_string()).map_err(err)?;
        if server != plan.inbounds().iter().any(|inbound| inbound.vless().is_some()) {
            return Err("unexpected VLESS fixture role".into());
        }
        let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy())
            .prepare()
            .map_err(err)?;
        let core = prepared.start().map_err(err)?;
        Ok(Self {
            address: core.listener_addrs()[0],
            control: core.control(),
            core: Some(core),
            resolver_queries,
        })
    }
    pub fn shutdown(&mut self) -> Result<Arc<CoreRunReport>, String> {
        let report = self
            .core
            .take()
            .ok_or("Core already stopped")?
            .shutdown()
            .map_err(err)?;
        if !report.cleanup_failures().is_empty() {
            return Err(format!("Core cleanup failed: {report:?}"));
        }
        if let Some(raw) = report.native_raw_socks()
            && (!raw.resource_cleanup_clean
                || raw.snapshot.raw_io != 0
                || raw.snapshot.worker_threads != 0)
        {
            return Err(format!("raw resources not reclaimed: {raw:?}"));
        }
        drop(TcpListener::bind(self.address).map_err(err)?);
        Ok(report)
    }
}
pub(super) fn socks(
    address: SocketAddr,
    target: SocketAddr,
    domain: bool,
    pipeline: &[u8],
) -> Result<TcpStream, String> {
    let mut socket = TcpStream::connect_timeout(&address, IO).map_err(err)?;
    bound(&socket)?;
    socket.write_all(&[5, 1, 0]).map_err(err)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(err)?;
    if method != [5, 0] {
        return Err("SOCKS NoAuth negotiation failed".to_owned());
    }
    let mut request = if domain {
        let mut request = vec![5, 1, 0, 3, 11];
        request.extend_from_slice(b"target.test");
        request
    } else {
        vec![5, 1, 0, 1, 127, 0, 0, 1]
    };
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
fn selected(name: &str, values: &[&str]) -> Result<String, String> {
    let value = std::env::var(name).map_err(err)?;
    if values.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(format!("invalid {name}: {value}"))
    }
}
pub(super) fn case_directory() -> Result<PathBuf, String> {
    let root =
        PathBuf::from(std::env::var_os("WENEED_RAW_TLS_DIR").ok_or("WENEED_RAW_TLS_DIR required")?);
    let directory = root.join("fixture");
    fs::create_dir(&directory).map_err(err)?;
    Ok(directory)
}
fn go_config(
    client: bool,
    address: SocketAddr,
    server: SocketAddr,
    material: &Material,
    target: SocketAddr,
) -> Value {
    if client {
        json!({
            "log": {"loglevel": "debug"},
            "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": address.port(), "protocol": "socks", "settings": {"auth": "noauth"}}],
            "outbounds": [{
                "tag": "raw",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": server.port(), "users": [{"id": UUID, "encryption": "none"}]}]},
                "streamSettings": {
                    "network": "raw",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "minVersion": "1.3",
                        "maxVersion": "1.3",
                        "disableSystemRoot": true,
                        "certificates": [{"certificateFile": material.root, "usage": "verify"}]
                    }
                }
            }]
        })
    } else {
        json!({
            "log": {"loglevel": "debug"},
            "dns": {"hosts": {"target.test": "127.0.0.1"}, "servers": []},
            "inbounds": [{
                "tag": "raw-server",
                "listen": "127.0.0.1",
                "port": address.port(),
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "raw",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": material.cert, "keyFile": material.key}],
                        "minVersion": "1.3",
                        "maxVersion": "1.3"
                    }
                }
            }],
            // External Xray peer blocks private destinations by default.
            // Permit only this owned local test listener; do not relax global policy.
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"domainStrategy": "UseIP", "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1"], "port": target.port()}]}
            }]
        })
    }
}
fn go_start(
    directory: &Path,
    config: &Value,
    address: SocketAddr,
) -> Result<fixed::ManagedXray, String> {
    let (binary, hash) = fixed::registered_peer(fixed::Peer::Xray)?;
    save(&directory.join("go-config.json"), config)?;
    save(
        &directory.join("go-identity.json"),
        &json!({"binary":binary,"sha256":hash}),
    )?;
    let mut preflight = fixed::ManagedXray::spawn(
        &binary,
        &directory.join("go-config.json"),
        directory.join("go-preflight.log"),
        directory.join("go-preflight-process.txt"),
        true,
    )?;
    if !preflight.wait_for_exit(IO)?.success() {
        return Err("Go config preflight failed".to_owned());
    }
    let mut process = fixed::ManagedXray::spawn(
        &binary,
        &directory.join("go-config.json"),
        directory.join("go.log"),
        directory.join("go-process.txt"),
        false,
    )?;
    fixed::wait_for_server_ready(address, &mut process)?;
    Ok(process)
}
fn exact(socket: &mut TcpStream, expected: &[u8]) -> Result<(), String> {
    let mut received = vec![0; expected.len()];
    socket.read_exact(&mut received).map_err(err)?;
    if received != expected {
        return Err(format!(
            "application bytes mismatch expected={} received={}",
            sha256(expected),
            sha256(&received)
        ));
    }
    Ok(())
}
pub(super) fn wait_client_sessions(core: &CoreOwner, count: usize) -> Result<(), String> {
    let deadline = Instant::now() + IO;
    loop {
        let snapshot = core
            .control
            .native_raw_socks_snapshot()
            .ok_or("missing raw snapshot")?;
        if snapshot.tasks_joined >= count {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("raw session did not finish: {snapshot:?}"));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One registered matrix cell keeps setup, independent target, ownership and phase evidence together"
)]
pub(super) fn run_interop() -> Result<(), String> {
    let path = selected("WENEED_RAW_TLS_PATH", &["rust-go", "go-rust", "rust-rust"])?;
    let target_kind = selected("WENEED_RAW_TLS_TARGET", &["ip", "domain"])?;
    let pattern = selected(
        "WENEED_RAW_TLS_PATTERN",
        &["client-first", "server-first", "pipeline"],
    )?;
    let directory = case_directory()?;
    let material = Material::generate(&directory)?;
    let (server_reservation, server_address) = listener()?;
    let (socks_reservation, socks_address) = listener()?;
    let (target_listener, target_address) = listener()?;
    let target_pattern = pattern.clone();
    save(
        &directory.join("case.json"),
        &json!({"path":path,"target":target_kind,"pattern":pattern,"server":server_address,"socks":socks_address,"target_address":target_address,"up_bytes":UP.len(),"down_bytes":DOWN.len(),"ack_bytes":ACK.len(),"establish_seconds":30,"io_seconds":15,"tls_version_required":"TLS1.3"}),
    )?;
    drop(server_reservation);
    drop(socks_reservation);
    let mut rust_server_config = server_config(server_address, &material);
    if target_kind == "domain" {
        // Freedom AsIs deliberately retains system lookup without configured
        // DNS. This fixture must resolve its reserved test name locally.
        rust_server_config["dns"] = json!({
            "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {"target.test": "127.0.0.1"}}}],
            "final": "hosts"
        });
    }
    let mut server = if path == "rust-go" {
        None
    } else {
        Some(CoreOwner::start(&rust_server_config, true)?)
    };
    let mut go = if path == "rust-rust" {
        None
    } else {
        Some(go_start(
            &directory,
            &go_config(
                path == "go-rust",
                if path == "go-rust" {
                    socks_address
                } else {
                    server_address
                },
                server_address,
                &material,
                target_address,
            ),
            if path == "go-rust" {
                socks_address
            } else {
                server_address
            },
        )?)
    };
    let mut client = if path == "go-rust" {
        None
    } else {
        Some(CoreOwner::start(
            &client_config(socks_address, server_address, &material),
            false,
        )?)
    };
    let target = thread::spawn(move || -> Result<Value, String> {
        let mut socket = accept(&target_listener)?;
        if target_pattern == "server-first" {
            socket.write_all(DOWN).map_err(err)?;
        }
        exact(&mut socket, UP)?;
        if target_pattern != "server-first" {
            socket.write_all(DOWN).map_err(err)?;
        }
        socket.write_all(ACK).map_err(err)?;
        let mut tail = [0; 1];
        if socket.read(&mut tail).map_err(err)? != 0 {
            return Err("unexpected trailing target upload".to_owned());
        }
        socket.shutdown(Shutdown::Write).map_err(err)?;
        Ok(
            json!({"accepted_local":socket.local_addr().map_err(err)?,"received_up_bytes":UP.len(),"up_sha256":sha256(UP),"sent_down_bytes":DOWN.len()+ACK.len(),"upload_eof":true}),
        )
    });
    let application = (|| {
        let mut socket = socks(
            socks_address,
            target_address,
            target_kind == "domain",
            if pattern == "pipeline" { UP } else { &[] },
        )?;
        if pattern == "server-first" {
            exact(&mut socket, DOWN)?;
        }
        if pattern != "pipeline" {
            socket.write_all(UP).map_err(err)?;
        }
        if pattern != "server-first" {
            exact(&mut socket, DOWN)?;
        }
        exact(&mut socket, ACK)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut tail = [0; 1];
        if socket.read(&mut tail).map_err(err)? != 0 {
            return Err("unexpected trailing application response".to_owned());
        }
        Ok::<_, String>(())
    })();
    let target_result = target.join().map_err(|_| "target panic".to_owned())?;
    if let Some(client) = &client {
        wait_client_sessions(client, 1)?;
    }
    let client_report = client.as_mut().map(CoreOwner::shutdown).transpose()?;
    let server_report = server.as_mut().map(CoreOwner::shutdown).transpose()?;
    if let Some(go) = &mut go {
        go.terminate()?;
    }
    let records = client
        .as_ref()
        .map_or_default(|owner| owner.control.drain_native_raw_socks_sessions());
    save(
        &directory.join("result.json"),
        &json!({"application_ok":application.is_ok(),"application_error":application.as_ref().err(),"target_ok":target_result.is_ok(),"target":target_result.as_ref().ok(),"target_error":target_result.as_ref().err(),"client_report":format!("{client_report:?}"),"server_report":format!("{server_report:?}"),"client_sessions":format!("{records:?}"),"server_dns":server.as_ref().map(|owner|owner.resolver_queries.lock().unwrap().clone()),"configured_dns":server_report.as_ref().and_then(|report|report.configured_network()).map(|dns|json!({"lookups_succeeded":dns.lookups_succeeded(),"lookups_failed":dns.lookups_failed(),"udp_queries":dns.udp_queries(),"tcp_queries":dns.configured_tcp_queries()})),"all_owners_stopped":true}),
    )?;
    application?;
    target_result?;
    if let Some(server) = &server {
        let queries = server.resolver_queries.lock().unwrap();
        if !queries.is_empty() {
            return Err(format!("unexpected DNS queries: {queries:?}"));
        }
        if target_kind == "domain" {
            let dns = server_report
                .as_ref()
                .and_then(|report| report.configured_network())
                .ok_or("domain fixture missing configured hosts owner")?;
            if dns.lookups_succeeded() != 1
                || dns.lookups_failed() != 0
                || dns.udp_queries() != 0
                || dns.configured_tcp_queries() != 0
            {
                return Err("local hosts fixture unexpectedly queried wire DNS".to_owned());
            }
        }
    }
    validate_client_records(&records, usize::from(client.is_some()))?;
    for record in &records {
        if record.report.io.request_header_accepted_bytes
            != if target_kind == "domain" { 34 } else { 26 }
            || record.report.io.payload_write_accepted_bytes != UP.len() as u64
            || record.report.io.payload_read_bytes != (DOWN.len() + ACK.len()) as u64
            || record.report.io.negotiated_alpn_escaped.is_some()
        {
            return Err(format!(
                "application byte counts or empty ALPN differ: {record:?}"
            ));
        }
    }
    if let Some(report) = &server_report {
        let Some(VlessServerCoreReport::Tls(tls)) = report.native_vless_server() else {
            return Err("missing TLS server report".to_owned());
        };
        if tls.tls13_handshakes() != 1
            || tls.vless_responses_flushed() != 1
            || tls.tls_handshake_failures() != 0
            || tls.first_negotiated_alpn().is_some()
            || tls.service().sessions_completed() != 1
            || tls.service().worker_panics() != 0
            || tls.application_bytes_read() != UP.len() as u64
            || tls.application_bytes_accepted() != (DOWN.len() + ACK.len()) as u64
        {
            return Err(format!("TLS server phase evidence incomplete: {tls:?}"));
        }
    }
    drop(TcpListener::bind(server_address).map_err(err)?);
    drop(TcpListener::bind(socks_address).map_err(err)?);
    drop(TcpListener::bind(target_address).map_err(err)?);
    Ok(())
}

pub(super) fn validate_client_records(
    records: &[CoreNativeRawSocksSessionRecord],
    expected: usize,
) -> Result<(), String> {
    if records.len() != expected {
        return Err(format!(
            "expected {expected} client records, got {}",
            records.len()
        ));
    }
    for record in records {
        let facts = &record.report.io;
        if facts.negotiated_tls_version != Some(0x0304)
            || facts.authenticated_at.is_none()
            || facts.request_submitted_at.is_none()
            || facts.response_validated_at.is_none()
            || facts.response_header_bytes != 2
            || facts.first_failure.is_some()
            || record.report.result != Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        {
            return Err(format!("missing TLS/VLESS phase proof: {record:?}"));
        }
        if facts.authenticated_at > facts.request_submitted_at {
            return Err("VLESS submitted before TLS authentication".to_owned());
        }
    }
    Ok(())
}

pub(super) fn run_halfclose() -> Result<(), String> {
    let directory = case_directory()?;
    let material = Material::generate(&directory)?;
    let (reservation, address) = listener()?;
    drop(reservation);
    let mut server = CoreOwner::start(&server_config(address, &material), true)?;
    let (reservation, socks_address) = listener()?;
    drop(reservation);
    let mut client = CoreOwner::start(&client_config(socks_address, address, &material), false)?;
    let mut outcomes = Vec::new();
    outcomes.push(halfclose_exchange(client.address, false, DELAY)?);
    wait_client_sessions(&client, 1)?;
    outcomes.push(halfclose_exchange(client.address, true, DELAY)?);
    wait_client_sessions(&client, 2)?;
    outcomes.push(cancel_after_download_eof(&client)?);
    wait_client_sessions(&client, 3)?;
    outcomes.push(halfclose_exchange(client.address, false, Duration::ZERO)?);
    wait_client_sessions(&client, 4)?;
    let client_report = client.shutdown()?;
    let server_report = server.shutdown()?;
    let records = client.control.drain_native_raw_socks_sessions();
    save(
        &directory.join("halfclose-result.json"),
        &json!({"outcomes":outcomes,"client":format!("{client_report:?}"),"server":format!("{server_report:?}"),"records":format!("{records:?}"),"same_core_sessions":4,"recovery_after_cancel":true,"delay_ms":1200,"all_owners_stopped":true}),
    )?;
    if records.len() != 4 {
        return Err(format!("expected four records: {records:?}"));
    }
    let good = records
        .iter()
        .filter(|record| {
            record.report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        })
        .cloned()
        .collect::<Vec<_>>();
    validate_client_records(&good, 3)?;
    if records
        .iter()
        .filter(|record| record.report.result == Ok(AsyncRawSocksSessionTermination::Cancelled))
        .count()
        != 1
    {
        return Err("missing exactly one session cancellation".to_owned());
    }
    for record in &good {
        if record.report.io.tls_peer_close_notify_at.is_none()
            || record.report.io.write_shutdown_at.is_none()
        {
            return Err(format!(
                "missing directional close_notify evidence: {record:?}"
            ));
        }
    }
    let Some(VlessServerCoreReport::Tls(tls)) = server_report.native_vless_server() else {
        return Err("missing TLS server report".to_owned());
    };
    if tls.tls13_handshakes() != 4
        || tls.vless_responses_flushed() != 4
        || tls.close_notify_sent() < 4
        || tls.close_notify_received() < 3
    {
        return Err(format!("TLS server halfclose evidence incomplete: {tls:?}"));
    }
    Ok(())
}

fn halfclose_exchange(
    socks_address: SocketAddr,
    reverse: bool,
    delay: Duration,
) -> Result<Value, String> {
    let (listener, target_address) = listener()?;
    let target = thread::spawn(move || -> Result<Value, String> {
        let mut socket = accept(&listener)?;
        if reverse {
            socket.write_all(DOWN).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
        }
        exact(&mut socket, UP)?;
        let mut probe = [0; 1];
        if socket.read(&mut probe).map_err(err)? != 0 {
            return Err("target expected upload EOF".to_owned());
        }
        let eof = Instant::now();
        if !reverse {
            thread::sleep(delay);
            socket.write_all(DOWN).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
        }
        Ok(
            json!({"target_upload_eof":true,"target_received_up_bytes":UP.len(),"target_sent_down_bytes":DOWN.len(),"target_delay_after_upload_eof_ms":eof.elapsed().as_millis()}),
        )
    });
    let application = (|| -> Result<Value, String> {
        let mut socket = socks(socks_address, target_address, false, &[])?;
        let eof_at;
        if reverse {
            exact(&mut socket, DOWN)?;
            let mut probe = [0; 1];
            if socket.read(&mut probe).map_err(err)? != 0 {
                return Err("application expected download EOF".to_owned());
            }
            eof_at = Instant::now();
            thread::sleep(delay);
            socket.write_all(UP).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
        } else {
            socket.write_all(UP).map_err(err)?;
            socket.shutdown(Shutdown::Write).map_err(err)?;
            eof_at = Instant::now();
            exact(&mut socket, DOWN)?;
            let mut probe = [0; 1];
            if socket.read(&mut probe).map_err(err)? != 0 {
                return Err("application expected download EOF".to_owned());
            }
        }
        if eof_at.elapsed() < delay {
            return Err("reverse data arrived below registered delay".to_owned());
        }
        Ok(
            json!({"application_download_eof":true,"application_up_bytes":UP.len(),"application_down_bytes":DOWN.len(),"elapsed_after_first_eof_ms":eof_at.elapsed().as_millis()}),
        )
    })();
    let target = target
        .join()
        .map_err(|_| "halfclose target panic".to_owned())?;
    Ok(
        json!({"direction":if reverse {"download-first"} else {"upload-first"},"application":application?,"target":target?}),
    )
}

fn cancel_after_download_eof(client: &CoreOwner) -> Result<Value, String> {
    let (listener, target_address) = listener()?;
    let target = thread::spawn(move || -> Result<Value, String> {
        let mut socket = accept(&listener)?;
        socket.write_all(DOWN).map_err(err)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut probe = [0; 1];
        let end = socket.read(&mut probe);
        match end {
            Ok(0) => Ok(json!({"target_ended_after_cancel":true,"kind":"EOF after cancellation"})),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                Ok(json!({"target_ended_after_cancel":true,"kind":format!("{:?}",error.kind())}))
            }
            Err(error) => Err(err(error)),
            _ => Err("unexpected upload in cancellation case".to_owned()),
        }
    });
    let application = (|| -> Result<usize, String> {
        let mut socket = socks(client.address, target_address, false, &[])?;
        exact(&mut socket, DOWN)?;
        let mut probe = [0; 1];
        if socket.read(&mut probe).map_err(err)? != 0 {
            return Err("missing EOF before cancellation".to_owned());
        }
        // Only this session is active. Query the four bounded IDs of this Core;
        // cancellation success identifies the owner, terminal record proves exit.
        (0..4)
            .find(|id| client.control.cancel_native_raw_session(*id))
            .ok_or("active session cancellation not delivered".to_owned())
    })();
    let target = target
        .join()
        .map_err(|_| "cancel target panic".to_owned())?;
    Ok(json!({"cancelled_id":application?,"target":target?}))
}
