// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only local credentials, real Core owners, fixed Go owner, and bounded application peer.
use super::runtime_api::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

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
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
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
#[derive(Clone)]
struct FixedResolver(Arc<Mutex<Vec<String>>>);
impl Resolver for FixedResolver {
    fn lookup(&self, name: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lock().unwrap().push(name.as_str().to_owned());
        assert_eq!(name.as_str(), "target.test", "fixture refuses external DNS");
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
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
    pub fn start(config: &Value, server: bool, material: &Path) -> Result<Self, String> {
        const MAX_ADDR_IN_USE_ATTEMPTS: usize = 8;
        let mut candidate = config.clone();
        for attempt in 0..MAX_ADDR_IN_USE_ATTEMPTS {
            let resolver_queries = Arc::new(Mutex::new(Vec::new()));
            let platform = PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none()
                    .with(PlatformNetworkPurpose::VlessRawTcp)
                    .with(PlatformNetworkPurpose::RealityTcp)
                    .with(PlatformNetworkPurpose::FreedomTcp)
                    .with(PlatformNetworkPurpose::DnsClassicUdp)
                    .with(PlatformNetworkPurpose::DnsTcp),
            );
            let plan = parse_native_config_json(&candidate.to_string()).map_err(err)?;
            if server != plan.inbounds().iter().any(|inbound| inbound.vless().is_some()) {
                return Err("unexpected VLESS fixture role".into());
            }
            let prepared = if candidate.get("dns").is_some() {
                ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy())
                    .with_vless_client(client_security(material)?)
                    .prepare()
                    .map_err(err)?
            } else {
                CoreInstanceBuilder::new(
                    plan,
                    FixedResolver(Arc::clone(&resolver_queries)),
                    FirstAddress,
                    platform,
                    policy(),
                )
                .with_vless_client(client_security(material)?)
                .prepare()
                .map_err(err)?
            };
            match prepared.start() {
                Ok(core) => {
                    return Ok(Self {
                        address: core.listener_addrs()[0],
                        control: core.control(),
                        core: Some(core),
                        resolver_queries,
                    });
                }
                Err(start_err)
                    if attempt + 1 < MAX_ADDR_IN_USE_ATTEMPTS
                        && matches!(
                            start_err.failure(),
                            CoreStartFailure::NativeRawSocks {
                                kind: std::io::ErrorKind::AddrInUse,
                            } | CoreStartFailure::DnsListener {
                                kind: std::io::ErrorKind::AddrInUse,
                            }
                        ) =>
                {
                    let (reservation, fresh) = listener()?;
                    drop(reservation);
                    if let Some(port_slot) = candidate
                        .get_mut("inbound")
                        .and_then(Value::as_array_mut)
                        .and_then(|arr| arr.first_mut())
                        .and_then(|inb| inb.get_mut("listen"))
                        .and_then(|listen| listen.get_mut("port"))
                    {
                        *port_slot = json!(fresh.port());
                        continue;
                    }
                    return Err(err(start_err));
                }
                Err(start_err) => return Err(err(start_err)),
            }
        }
        Err("exhausted AddrInUse retries starting CoreOwner".into())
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

fn client_security(material: &Path) -> Result<CoreVlessClientConfig, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            fs::read(material.join("root.der")).map_err(err)?,
        ))
        .map_err(err)?;
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(err)?;
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .map_err(err)?;
    Ok(CoreVlessClientConfig::new(
        reality,
        [26, 6, 27],
        provider,
        verifier,
    ))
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
