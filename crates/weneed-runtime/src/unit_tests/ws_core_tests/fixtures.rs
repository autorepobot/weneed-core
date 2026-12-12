// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned, bounded, loopback-only fixtures for the formal WS Core controls.

use super::*;
use crate::ws_transport::{
    WsClosureSnapshot, WsProtocolCloseBoundary, WsRetirementErrorSource, WsRetirementOutcome,
    WsRole,
};

pub(super) const UUID: &str = "00000000-0000-0000-0000-000000000001";
pub(super) const TARGET_DOMAIN: &str = "ws-target.invalid";
pub(super) const HTTP_HOST: &str = "cdn.ws-core.invalid";
pub(super) const TLS_NAME: &str = "ws-core.example.test";
pub(super) const BOUND: Duration = Duration::from_secs(15);
pub(super) const FLIGHT_GAP: Duration = Duration::from_millis(200);
const X25519_SECRET: [u8; 32] = [0x5a; 32];
const MLKEM_SEED: [u8; 64] = [0x6b; 64];

#[derive(Clone, Copy, Debug)]
pub(super) enum KeyKind {
    X25519,
    MlKem768,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Case {
    pub name: &'static str,
    pub wss: bool,
    pub appearance: Option<&'static str>,
    pub rtt: &'static str,
    pub key: KeyKind,
    pub vision: bool,
    pub early_data: usize,
    pub heartbeat: u32,
}

impl Case {
    pub fn sessions(self) -> usize {
        if self.appearance.is_some() && self.rtt == "0rtt" {
            2
        } else {
            1
        }
    }

    pub fn encryption(self, server: bool) -> String {
        let Some(appearance) = self.appearance else {
            return "none".to_owned();
        };
        let key = match (self.key, server) {
            (KeyKind::X25519, true) => base64url(&X25519_SECRET),
            (KeyKind::X25519, false) => {
                base64url(&weneed_vless_encryption::x25519_public_key(&X25519_SECRET).unwrap())
            }
            (KeyKind::MlKem768, true) => base64url(&MLKEM_SEED),
            (KeyKind::MlKem768, false) => base64url(
                weneed_vless_encryption::mlkem768_public_key_from_seed(&MLKEM_SEED)
                    .unwrap()
                    .as_ref(),
            ),
        };
        let strategy = if server { "60s" } else { self.rtt };
        format!("mlkem768x25519plus.{appearance}.{strategy}.100-35-35.{key}")
    }

    pub fn native_encryption(self, server: bool) -> Option<Value> {
        let appearance = self.appearance?;
        let key = match (self.key, server) {
            (KeyKind::X25519, true) => base64url(&X25519_SECRET),
            (KeyKind::X25519, false) => {
                base64url(&weneed_vless_encryption::x25519_public_key(&X25519_SECRET).unwrap())
            }
            (KeyKind::MlKem768, true) => base64url(&MLKEM_SEED),
            (KeyKind::MlKem768, false) => base64url(
                weneed_vless_encryption::mlkem768_public_key_from_seed(&MLKEM_SEED)
                    .unwrap()
                    .as_ref(),
            ),
        };
        if server {
            Some(json!({
                "scheme": "mlkem768x25519plus",
                "mode": appearance,
                "ticketSecs": {"min": 60, "max": 60},
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                "privateKeys": [key]
            }))
        } else {
            Some(json!({
                "scheme": "mlkem768x25519plus",
                "mode": appearance,
                "rtt": self.rtt,
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                "publicKeys": [key]
            }))
        }
    }
}

pub(super) const CASES: [Case; 6] = [
    Case {
        name: "ws-none",
        wss: false,
        appearance: None,
        rtt: "1rtt",
        key: KeyKind::X25519,
        vision: false,
        early_data: 4096,
        heartbeat: 0,
    },
    Case {
        name: "wss-none",
        wss: true,
        appearance: None,
        rtt: "1rtt",
        key: KeyKind::X25519,
        vision: false,
        early_data: 0,
        heartbeat: 0,
    },
    Case {
        name: "ws-native-1rtt",
        wss: false,
        appearance: Some("native"),
        rtt: "1rtt",
        key: KeyKind::X25519,
        vision: false,
        early_data: 4096,
        heartbeat: 0,
    },
    Case {
        name: "wss-xorpub-0rtt",
        wss: true,
        appearance: Some("xorpub"),
        rtt: "0rtt",
        key: KeyKind::X25519,
        vision: false,
        early_data: 16,
        heartbeat: 0,
    },
    Case {
        name: "ws-random-vision-mlkem",
        wss: false,
        appearance: Some("random"),
        rtt: "1rtt",
        key: KeyKind::MlKem768,
        vision: true,
        early_data: 4096,
        heartbeat: 1,
    },
    Case {
        name: "wss-native-vision-0rtt-mlkem",
        wss: true,
        appearance: Some("native"),
        rtt: "0rtt",
        key: KeyKind::MlKem768,
        vision: true,
        early_data: 4096,
        heartbeat: 0,
    },
];

pub(super) struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("WS client resolved a tunneled business domain: {domain:?}")
    }
}

pub(super) fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener = SocksListenerPolicy::new(8, 16, poll, BOUND, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, BOUND).unwrap()
}

pub(super) fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

pub(super) struct MaterialDirectory {
    pub path: PathBuf,
    files: Mutex<Vec<PathBuf>>,
}

impl MaterialDirectory {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "weneed-ws-core-{label}-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&path).unwrap();
        Self {
            path,
            files: Mutex::new(Vec::new()),
        }
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> String {
        assert_eq!(Path::new(name).components().count(), 1);
        let path = self.path.join(name);
        std::fs::write(&path, bytes).unwrap();
        self.files.lock().unwrap().push(path.clone());
        path.to_string_lossy().into_owned()
    }
}

impl Drop for MaterialDirectory {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "WS fixture failure evidence retained at {}",
                self.path.display()
            );
            return;
        }
        // Remove only files created through this owner, never a recursive tree.
        for path in self.files.get_mut().unwrap() {
            assert_eq!(path.parent(), Some(self.path.as_path()));
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.path);
    }
}

pub(super) struct Certificates {
    files: MaterialDirectory,
    pub certificate: String,
    pub key: String,
}

impl Certificates {
    pub fn new(label: &str) -> Self {
        let generated =
            rcgen::generate_simple_self_signed(vec![TLS_NAME.to_owned(), "127.0.0.1".to_owned()])
                .unwrap();
        let files = MaterialDirectory::new(label);
        let certificate = files.write("certificate.pem", &pem("CERTIFICATE", generated.cert.der()));
        let key = files.write(
            "key.pem",
            &pem("PRIVATE KEY", &generated.signing_key.serialize_der()),
        );
        Self {
            files,
            certificate,
            key,
        }
    }

    pub fn from_der_chain(label: &str, chain: &[Vec<u8>], key_der: &[u8]) -> Self {
        let files = MaterialDirectory::new(label);
        let chain = chain
            .iter()
            .flat_map(|der| pem("CERTIFICATE", der))
            .collect::<Vec<_>>();
        let certificate = files.write("certificate.pem", &chain);
        let key = files.write("key.pem", &pem("PRIVATE KEY", key_der));
        Self {
            files,
            certificate,
            key,
        }
    }

    pub fn write_root(&self, der: &[u8]) -> String {
        self.files.write("root.pem", &pem("CERTIFICATE", der))
    }
}

pub(super) fn pem(label: &str, bytes: &[u8]) -> Vec<u8> {
    let encoded = base64(bytes, false, true);
    format!("-----BEGIN {label}-----\n{encoded}\n-----END {label}-----\n").into_bytes()
}

pub(super) fn base64url(bytes: &[u8]) -> String {
    base64(bytes, true, false)
}

fn base64(bytes: &[u8], url: bool, padding: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(alphabet[usize::from(a >> 2)]));
        output.push(char::from(alphabet[usize::from((a & 3) << 4 | b >> 4)]));
        if chunk.len() > 1 {
            output.push(char::from(alphabet[usize::from((b & 15) << 2 | c >> 6)]));
        } else if padding {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(alphabet[usize::from(c & 63)]));
        } else if padding {
            output.push('=');
        }
    }
    output
}

pub(super) fn stream(
    case: Case,
    server: bool,
    certificates: &Certificates,
    official: bool,
) -> Value {
    // Go's listener compares URL.Path to the entire configured string. Its
    // listener therefore uses a bare path, while clients still send a query.
    let path = if official && server {
        format!("/ws-core?ed={}", case.early_data)
    } else {
        format!("/ws-core?token=core-query&ed={}", case.early_data)
    };
    let mut value = json!({
        "network":"websocket", "security":if case.wss { "tls" } else { "none" },
        "wsSettings":{"path":path,"host":HTTP_HOST,"heartbeatPeriod":case.heartbeat}
    });
    if !server {
        value["wsSettings"]["headers"] = json!({
            "User-Agent":"ws-core-controls", "X-Ws-Core-Fixture":"formal-core"
        });
    }
    if case.wss {
        value["tlsSettings"] = if server {
            json!({"minVersion":"1.3","maxVersion":"1.3","alpn":["http/1.1"],
                "certificates":[{"certificateFile":certificates.certificate,"keyFile":certificates.key}]})
        } else if official {
            json!({"serverName":TLS_NAME,"minVersion":"1.3","maxVersion":"1.3", "alpn":["http/1.1"],
                "disableSystemRoot":true,"certificates":[{"certificateFile":certificates.certificate,"usage":"verify"}]})
        } else {
            json!({"serverName":TLS_NAME,"minVersion":"1.3","maxVersion":"1.3", "alpn":["http/1.1"],
                "rootCertificates":[certificates.certificate]})
        };
    }
    value
}

fn native_transport_and_security(
    case: Case,
    server: bool,
    certificates: &Certificates,
) -> (Value, Value) {
    let mut ws = json!({
        "path": "/ws-core?token=core-query",
        "host": HTTP_HOST,
        "maxEarlyDataBytes": case.early_data,
        "heartbeatIntervalSecs": case.heartbeat
    });
    if !server {
        ws["headers"] = json!({
            "User-Agent": "ws-core-controls",
            "X-Ws-Core-Fixture": "formal-core"
        });
    }
    let transport = json!({"type": "ws", "settings": ws});
    let security = if case.wss {
        if server {
            json!({
                "type": "tls",
                "settings": {
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "alpn": ["http/1.1"],
                    "certificates": [{"certFile": certificates.certificate, "keyFile": certificates.key}]
                }
            })
        } else {
            json!({
                "type": "tls",
                "settings": {
                    "serverName": TLS_NAME,
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "alpn": ["http/1.1"],
                    "trust": {"caCertFiles": [certificates.certificate]}
                }
            })
        }
    } else {
        json!({"type": "none"})
    };
    (transport, security)
}

pub(super) fn server_value(
    case: Case,
    address: SocketAddr,
    certificates: &Certificates,
    official: bool,
) -> Value {
    if official {
        let mut value = json!({
            "inbounds":[{"tag":"ws-server","listen":address.ip().to_string(),"port":address.port(),"protocol":"vless",
                "settings":{"decryption":case.encryption(true),"clients":[{"id":UUID,"flow":if case.vision { "xtls-rprx-vision" } else { "" }}]},
                "streamSettings":stream(case,true,certificates,true)}],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}],
            "dns":{"hosts":{(format!("full:{TARGET_DOMAIN}")):"127.0.0.1"}},
            "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":[format!("full:{TARGET_DOMAIN}")],"outboundTag":"direct"}]}
        });
        value["log"] = json!({"loglevel":"warning"});
        // Official 45cf Freedom defaults to AsIs, which leaves a domain for
        // the system dialer rather than consulting Xray's configured hosts.
        // ForceIPv4 consults internal DNS and fails closed on a hosts miss;
        // UseIPv4 alone can fall back to a domain/system dial after failure.
        // Fixed 45cf also blocks private destinations for a VLESS inbound by
        // default. Explicitly permit only this fixture's IPv4 loopback target;
        // otherwise a successful DNS lookup enters a 30..90s blackhole.
        value["outbounds"][1]["settings"] = json!({
            "domainStrategy":"ForceIPv4",
            "finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"]}]
        });
        value["dns"] = official_dns();
        return value;
    }
    let (transport, security) = native_transport_and_security(case, true, certificates);
    let mut user = json!({"uuid": UUID});
    if case.vision {
        user["flow"] = json!("vision");
    }
    let mut settings = json!({"users": [user]});
    if let Some(decryption) = case.native_encryption(true) {
        settings["decryption"] = decryption;
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "ws-server",
            "protocol": "vless",
            "listen": {"address": address.ip().to_string(), "port": address.port()},
            "settings": settings,
            "transport": transport,
            "security": security
        }],
        "dns": {
            "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {(TARGET_DOMAIN): "127.0.0.1"}}}],
            "final": "hosts"
        },
        "outbound": [{"tag": "direct", "protocol": "direct", "dial": {"domainResolver": "hosts"}}],
        "route": {
            "rules": [
                {"when": {"domain": [TARGET_DOMAIN]}, "action": {"type": "route", "outbound": "direct"}},
                {"action": {"type": "reject"}}
            ]
        }
    })
}

pub(super) fn client_value(
    case: Case,
    address: SocketAddr,
    server: SocketAddr,
    certificates: &Certificates,
    official: bool,
) -> Value {
    if official {
        let mut value = json!({
            "inbounds":[{"tag":"ws-socks","listen":address.ip().to_string(),"port":address.port(),"protocol":"socks","settings":{"auth":"noauth"}}],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"ws","protocol":"vless",
                "settings":{"address":server.ip().to_string(),"port":server.port(),"id":UUID,
                    "encryption":case.encryption(false),"flow":if case.vision { "xtls-rprx-vision" } else { "" }},
                "streamSettings":stream(case,false,certificates,true)}],
            "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":[format!("full:{TARGET_DOMAIN}")],"outboundTag":"ws"}]}
        });
        value["log"] = json!({"loglevel":"warning"});
        value["dns"] = official_dns();
        return value;
    }
    let (transport, security) = native_transport_and_security(case, false, certificates);
    let mut settings = json!({"uuid": UUID});
    if case.vision {
        settings["flow"] = json!("vision");
    }
    if let Some(encryption) = case.native_encryption(false) {
        settings["encryption"] = encryption;
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "ws-socks",
            "protocol": "socks",
            "listen": {"address": address.ip().to_string(), "port": address.port()},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "ws",
            "protocol": "vless",
            "server": {"address": server.ip().to_string(), "port": server.port()},
            "settings": settings,
            "transport": transport,
            "security": security
        }],
        "route": {
            "rules": [
                {"when": {"domain": [TARGET_DOMAIN]}, "action": {"type": "route", "outbound": "ws"}},
                {"action": {"type": "reject"}}
            ]
        }
    })
}

fn official_dns() -> Value {
    json!({
        "hosts":{(TARGET_DOMAIN):"127.0.0.1"},
        "queryStrategy":"UseIPv4",
        "useSystemHosts":false,
        "disableFallback":true,
        "servers":[{"address":"tcp+local://127.0.0.1:1","queryStrategy":"UseIPv4","timeoutMs":250}]
    })
}

pub(super) fn start_server(
    case: Case,
    certificates: &Certificates,
    official_client: bool,
) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let mut value = server_value(case, address, certificates, false);
    if official_client {
        value["inbound"][0]["transport"]["settings"]["path"] = json!("/ws-core");
    }
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    // No explicit execution override: selecting WS in formal configuration
    // must choose the shared WS server engine at the default public entry.
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_vless_server_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}

pub(super) fn start_client_value(value: &Value) -> CoreInstance {
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy())
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

pub(super) fn start_server_value(value: &Value) -> CoreInstance {
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

pub(super) fn start_client(
    case: Case,
    server: SocketAddr,
    certificates: &Certificates,
) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let value = client_value(
        case,
        reservation.local_addr().unwrap(),
        server,
        certificates,
        false,
    );
    drop(reservation);
    start_client_value(&value)
}

pub(super) fn bounded(socket: &TcpStream) {
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}

pub(super) fn socks_connect(address: SocketAddr, target_port: u16, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&target_port.to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    read_socks_success(&mut socket);
    socket
}

fn read_socks_success(socket: &mut TcpStream) {
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(&header[..3], &[5, 0, 0], "SOCKS connect failed: {header:?}");
    let tail = match header[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0];
            socket.read_exact(&mut length).unwrap();
            usize::from(length[0]) + 2
        }
        other => panic!("invalid SOCKS response address type {other}"),
    };
    socket.read_exact(&mut vec![0; tail]).unwrap();
}

pub(super) fn payload(length: usize, salt: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 31 + salt) % 251).unwrap())
        .collect()
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut output = String::new();
    for byte in digest.as_ref() {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

pub(super) fn accept(listener: &TcpListener, cancel: &AtomicBool) -> std::io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + BOUND;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        match listener.accept() {
            Ok((socket, _)) => {
                // Windows accepts inherit the listener's nonblocking mode.
                // This fixture uses synchronous Read/Write with OS timeouts;
                // the product's async sockets retain their own mode.
                socket.set_nonblocking(false)?;
                bounded(&socket);
                return Ok(socket);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) struct TargetPeer {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    active: Arc<Mutex<Option<TcpStream>>>,
    owner: Option<JoinHandle<()>>,
}

impl TargetPeer {
    pub fn spawn(sessions: usize, upload: Vec<u8>, download: Vec<u8>) -> Self {
        Self::spawn_with_close(sessions, upload, download, false)
    }

    pub fn spawn_target_eof(sessions: usize, upload: Vec<u8>, download: Vec<u8>) -> Self {
        Self::spawn_with_close(sessions, upload, download, true)
    }

    fn spawn_with_close(
        sessions: usize,
        upload: Vec<u8>,
        download: Vec<u8>,
        target_eof: bool,
    ) -> Self {
        Self::script(move |listener, stop, active| {
            for sequence in 0..sessions {
                let mut socket = accept(&listener, &stop).unwrap();
                *active.lock().unwrap() = Some(socket.try_clone().unwrap());
                let mut received = vec![0; upload.len()];
                socket.read_exact(&mut received).unwrap();
                assert_eq!(received, upload, "target upload #{sequence}");
                socket.write_all(&download).unwrap();
                if target_eof {
                    // The target originates download EOF only after the full
                    // reply. The application client still keeps upload open;
                    // Rust's server must originate WS Close in response.
                    socket.shutdown(Shutdown::Write).unwrap();
                }
                let mut tail = Vec::new();
                socket.read_to_end(&mut tail).unwrap();
                assert!(tail.is_empty(), "new data followed the complete upload");
                eprintln!(
                    "WS_TARGET session={sequence} upload_len={} upload_sha256={} download_len={} download_sha256={}",
                    received.len(),
                    sha256(&received),
                    download.len(),
                    sha256(&download)
                );
                *active.lock().unwrap() = None;
            }
        })
    }

    pub fn script(
        run: impl FnOnce(TcpListener, Arc<AtomicBool>, Arc<Mutex<Option<TcpStream>>>) + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(None));
        let thread_stop = Arc::clone(&stop);
        let thread_active = Arc::clone(&active);
        let owner = thread::spawn(move || run(listener, thread_stop, thread_active));
        Self {
            address,
            stop,
            active,
            owner: Some(owner),
        }
    }

    pub fn join(mut self) {
        self.owner.take().unwrap().join().unwrap();
        assert!(
            TcpListener::bind(self.address).is_ok(),
            "target listener remained owned"
        );
    }
}

impl Drop for TargetPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(socket) = self.active.lock().unwrap().as_ref() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

/// A known-length application target whose original sockets remain owned
/// until the Rust client Core has reached its audited terminal state. Fixed
/// Go Freedom does not promise target upload EOF on WS Close.
pub(super) struct ClientTerminalTarget {
    pub address: SocketAddr,
    expected: usize,
    release: Option<std::sync::mpsc::SyncSender<()>>,
    peer: Option<TargetPeer>,
}

impl ClientTerminalTarget {
    pub fn spawn(sessions: usize, upload: Vec<u8>, download: Vec<u8>) -> Self {
        let (release, closed) = std::sync::mpsc::sync_channel(1);
        let peer = TargetPeer::script(move |listener, stop, active| {
            let mut held = Vec::with_capacity(sessions);
            for sequence in 0..sessions {
                let mut socket = accept(&listener, &stop).unwrap();
                *active.lock().unwrap() = Some(socket.try_clone().unwrap());
                let mut received = vec![0; upload.len()];
                socket.read_exact(&mut received).unwrap();
                assert_eq!(received, upload, "official target upload #{sequence}");
                socket.write_all(&download).unwrap();
                eprintln!(
                    "WS_TARGET_KNOWN_LENGTH session={sequence} upload_len={} upload_sha256={} download_len={} download_sha256={} peer_upload_eof_observed=false",
                    received.len(),
                    sha256(&received),
                    download.len(),
                    sha256(&download)
                );
                *active.lock().unwrap() = None;
                // In the two-session 0-RTT controls, the first target need not
                // close before the next independent TCP target is accepted.
                held.push(socket);
            }
            closed
                .recv_timeout(BOUND)
                .expect("Rust client terminal target gate");
            for socket in held {
                socket.shutdown(Shutdown::Both).unwrap();
            }
            eprintln!(
                "WS_TARGET_FIXTURE_CLOSED sessions={sessions} after_rust_client_core_terminal=true peer_upload_eof_observed=false"
            );
        });
        Self {
            address: peer.address,
            expected: sessions,
            release: Some(release),
            peer: Some(peer),
        }
    }

    pub fn close_after_client(mut self, report: &CoreRunReport) {
        let raw = report.native_raw_socks().unwrap();
        assert!(raw.resource_cleanup_clean, "{raw:?}");
        assert_eq!(raw.snapshot.reports_completed, self.expected);
        assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
        assert_eq!(
            (
                raw.snapshot.worker_threads,
                raw.snapshot.active,
                raw.snapshot.raw_io
            ),
            (0, 0, 0)
        );
        assert_eq!(report.cleanup_failures(), []);
        self.release.take().unwrap().send(()).unwrap();
        self.peer.take().unwrap().join();
    }
}

impl Drop for ClientTerminalTarget {
    fn drop(&mut self) {
        // Release this fixture's gate before TargetPeer's exact stop/join, so
        // an assertion failure cannot leave the receipt owner waiting for us.
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(peer) = self.peer.take() {
            drop(peer);
        }
    }
}

pub(super) fn exchange(address: SocketAddr, target: SocketAddr, case: Case, sequence: usize) {
    exchange_close_mode(address, target, case, sequence, None);
}

pub(super) fn exchange_passive_close(
    address: SocketAddr,
    target: SocketAddr,
    case: Case,
    sequence: usize,
    control: &CoreControl,
) {
    exchange_close_mode(address, target, case, sequence, Some(control));
}

fn exchange_close_mode(
    address: SocketAddr,
    target: SocketAddr,
    case: Case,
    sequence: usize,
    responder_control: Option<&CoreControl>,
) {
    let passive_close = responder_control.is_some();
    let upload = payload(70_003, 17);
    let download = payload(79_111, 29);
    let first = 57;
    let mut socket = socks_connect(address, target.port(), &upload[..first]);
    socket.write_all(&upload[first..]).unwrap();
    let mut received = vec![0; download.len()];
    socket.read_exact(&mut received).unwrap();
    assert_eq!(received, download, "{} download #{sequence}", case.name);
    if case.heartbeat != 0 && !passive_close {
        // Leave an established, otherwise idle connection across a heartbeat
        // interval before its ordinary Close. This is not a Pong-timeout claim.
        thread::sleep(Duration::from_millis(1100));
    }
    if let Some(control) = responder_control {
        let deadline = Instant::now() + BOUND;
        loop {
            let snapshot = control.native_vless_server_snapshot().unwrap();
            assert_eq!(
                snapshot.relay_failures, 0,
                "Go responder close failed: {snapshot:?}"
            );
            if snapshot.sessions_completed > sequence
                && snapshot.session_tasks == 0
                && snapshot.raw_io == 0
            {
                eprintln!(
                    "WS_GO_RESPONDER_BARRIER session={sequence} rust_sessions_completed={} rust_session_tasks={} rust_relay_failures={} socks_upload_still_open=true",
                    snapshot.sessions_completed, snapshot.session_tasks, snapshot.relay_failures
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Rust WS Close terminal barrier: {snapshot:?}"
            );
            // Poll cadence only schedules observation; the proven terminal
            // predicate, never elapsed sleep, authorizes the later SOCKS FIN.
            thread::sleep(Duration::from_millis(5));
        }
    }
    // In responder mode this happens only AFTER the Rust WS Close and carrier
    // retirement. It releases Go's separate local SOCKS request task; it cannot
    // be the event which caused the already-proven WS close handshake.
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert!(
        tail.is_empty(),
        "business bytes after the known complete download"
    );
    eprintln!(
        "WS_CLIENT case={} session={sequence} upload_len={} upload_sha256={} download_len={} download_sha256={} passive_close={passive_close}",
        case.name,
        upload.len(),
        sha256(&upload),
        received.len(),
        sha256(&received)
    );
}

pub(super) fn wait_client(control: &CoreControl, expected: usize) {
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control
            .native_raw_socks_snapshot()
            .expect("configuration selected the WS client executor");
        if snapshot.tasks_joined >= expected {
            return;
        }
        assert!(Instant::now() < deadline, "WS client drain: {snapshot:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn finish_client(
    core: CoreInstance,
    case: Case,
) -> Vec<CoreNativeRawSocksSessionRecord> {
    finish_client_report(core, case).0
}

pub(super) fn finish_client_report(
    core: CoreInstance,
    case: Case,
) -> (Vec<CoreNativeRawSocksSessionRecord>, Arc<CoreRunReport>) {
    finish_client_with_peer(core, case, false)
}

pub(super) fn finish_xray_client_report(
    core: CoreInstance,
    case: Case,
) -> (Vec<CoreNativeRawSocksSessionRecord>, Arc<CoreRunReport>) {
    finish_client_with_peer(core, case, true)
}

#[allow(
    clippy::too_many_lines,
    reason = "One terminal client audit retains business, close, carrier and original owner assertions together"
)]
fn finish_client_with_peer(
    core: CoreInstance,
    case: Case,
    official: bool,
) -> (Vec<CoreNativeRawSocksSessionRecord>, Arc<CoreRunReport>) {
    let control = core.control();
    wait_client(&control, case.sessions());
    let address = core.listener_addrs()[0];
    let report = core.shutdown().unwrap();
    assert_eq!(
        report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    let records = control.drain_native_raw_socks_sessions();
    for record in &records {
        let io = &record.report.io;
        eprintln!(
            "WS_CLIENT_TERMINAL case={} session={} result={:?} direct_read={} direct_write={} direct_read_bytes={} direct_write_accepted_bytes={} live_active={} live_io={} tasks_started={} tasks_joined={}",
            case.name,
            record.id,
            record.report.result,
            io.encryption_direct_read_committed,
            io.encryption_direct_write_committed,
            io.encryption_direct_read_bytes,
            io.encryption_direct_write_accepted_bytes,
            raw.snapshot.active,
            raw.snapshot.raw_io,
            raw.snapshot.tasks_started,
            raw.snapshot.tasks_joined
        );
    }
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
    assert_eq!(raw.snapshot.task_panics, 0);
    assert_eq!(
        (
            raw.snapshot.worker_threads,
            raw.snapshot.active,
            raw.snapshot.sockets,
            raw.snapshot.raw_io,
            raw.snapshot.reserved_active,
            raw.snapshot.reserved_handshakes
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(records.len(), case.sessions());
    for record in &records {
        assert!(record.report.result.is_ok(), "{record:?}");
        assert_eq!(record.report.close_error, None, "{record:?}");
        assert_eq!(record.report.io.first_failure, None, "{record:?}");
        let closure = record
            .report
            .io
            .ws_closure
            .as_ref()
            .expect("actual WS closure facts");
        if official {
            assert_official_ws_closure(case, record.id, closure, WsRole::Client);
        } else {
            assert_clean_ws_closure(closure, case, WsRole::Client);
        }
        assert_ws_tls_eof_facts(&record.report.io, case);
        assert!(
            matches!(
                record.report.upload_end,
                Some(VlessRawUploadEnd::WebSocketConnectionClosed { .. })
            ),
            "{record:?}"
        );
        let expected = if case.vision {
            VlessRawBodyMode::VisionEncrypted
        } else if case.appearance.is_some() {
            VlessRawBodyMode::Encrypted
        } else {
            VlessRawBodyMode::Plain
        };
        assert_eq!(record.report.io.body_mode, Some(expected));
    }
    if case.appearance.is_some() {
        assert_eq!(
            records[0].report.io.encryption_handshake_mode,
            Some(VlessRawEncryptionHandshake::OneRtt)
        );
        if case.sessions() == 2 {
            assert_eq!(
                records[1].report.io.encryption_handshake_mode,
                Some(VlessRawEncryptionHandshake::ZeroRtt)
            );
        }
    }
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    assert!(
        TcpListener::bind(address).is_ok(),
        "client listener remained owned"
    );
    (records, report)
}

fn expected_protocol_boundary(case: Case, role: WsRole) -> WsProtocolCloseBoundary {
    if case.wss && role == WsRole::Client {
        WsProtocolCloseBoundary::TlsCloseNotifyFlushed
    } else {
        WsProtocolCloseBoundary::CarrierShutdown
    }
}

fn assert_ws_protocol_phase(closure: &WsClosureSnapshot, case: Case, role: WsRole) {
    let expected = expected_protocol_boundary(case, role);
    assert_eq!(
        closure.protocol_close_boundary,
        Some(expected),
        "configured WS protocol close boundary for {} {role:?}: {closure:?}",
        case.name
    );
    eprintln!(
        "WS_PROTOCOL_ASSERTION case={} role={role:?} expected={expected:?} closure={closure:?}",
        case.name
    );
    let protocol = closure
        .protocol_closed_at
        .expect("actual WS protocol close");
    let retired = closure.retired_at.expect("original owner retired");
    assert!(protocol <= retired, "{closure:?}");
    let close = closure.local_close.expect("local Close was queued");
    let written = close.written_at.expect("complete local Close was written");
    let flushed = close.flushed_at.expect("local Close flush completed");
    assert!(
        close.queued_at <= written && written <= flushed && flushed <= protocol,
        "{closure:?}"
    );
    match expected {
        WsProtocolCloseBoundary::CarrierShutdown => {
            let local = closure
                .local_shutdown_at
                .expect("actual local carrier shutdown");
            assert!(flushed <= local && local <= protocol, "{closure:?}");
        }
        WsProtocolCloseBoundary::TlsCloseNotifyFlushed => {
            let tls = closure.tls.expect("actual WSS protocol close observation");
            let queued = tls
                .local_close_notify_queued_at
                .expect("actual local TLS notify queue");
            let notify_written = tls
                .local_close_notify_written_at
                .expect("complete local TLS notify write");
            let notify_flushed = tls
                .local_close_notify_flushed_at
                .expect("actual local TLS notify flush");
            assert!(
                queued <= notify_written
                    && notify_written <= notify_flushed
                    && flushed <= notify_flushed
                    && notify_flushed <= protocol,
                "{closure:?}"
            );
            if let Some(local) = closure.local_shutdown_at {
                assert!(protocol <= local && local <= retired, "{closure:?}");
            }
        }
    }
    assert!(
        closure
            .peer_close
            .expect("validated peer Close")
            .received_at
            <= protocol,
        "{closure:?}"
    );
    assert_eq!(closure.post_close_bytes, 0, "{closure:?}");
}

pub(super) fn assert_clean_ws_closure(closure: &WsClosureSnapshot, case: Case, role: WsRole) {
    assert_ws_protocol_phase(closure, case, role);
    let local = closure
        .local_shutdown_at
        .expect("actual local carrier shutdown");
    let peer = closure.peer_eof_at.expect("actual peer carrier EOF");
    assert!(
        local <= peer && peer <= closure.retired_at.unwrap(),
        "{closure:?}"
    );
    assert_eq!(
        closure.outcome,
        Some(WsRetirementOutcome::PeerEof),
        "{closure:?}"
    );
    assert_eq!(closure.retirement_error, None, "{closure:?}");
    if let Some(tls) = closure.tls {
        let queued = tls
            .local_close_notify_queued_at
            .expect("actual local TLS notify queue");
        let written = tls
            .local_close_notify_written_at
            .expect("complete local TLS notify write");
        let flushed = tls
            .local_close_notify_flushed_at
            .expect("actual local TLS notify flush");
        let local = tls.local_shutdown_at.expect("actual TLS carrier shutdown");
        assert!(
            queued <= written && written <= flushed && flushed <= local,
            "{closure:?}"
        );
        assert!(
            tls.peer_close_notify_at
                .expect("authenticated peer notification")
                <= peer,
            "{closure:?}"
        );
        assert!(tls.first_failure.is_none(), "{closure:?}");
    }
}

pub(super) fn assert_ws_tls_eof_facts(io: &crate::vless_raw_state::VlessRawIoSnapshot, case: Case) {
    let closure = io.ws_closure.as_ref().expect("actual WS closure facts");
    let expected = if case.wss {
        let tls = closure.tls.expect("actual WSS carrier observation");
        if let Some(peer_eof) = closure.peer_eof_at {
            assert!(
                tls.peer_close_notify_at
                    .expect("strict TLS EOF requires observed notify")
                    <= peer_eof,
                "{io:?}"
            );
        }
        tls.peer_close_notify_at
    } else {
        None
    };
    assert_eq!(
        io.tls_peer_close_notify_at, expected,
        "legacy TLS notify time must use the actual TLS-owner observation: {io:?}"
    );
}

fn assert_official_ws_closure(
    case: Case,
    sequence: usize,
    closure: &WsClosureSnapshot,
    role: WsRole,
) {
    // Registered boundary: the business/Close result has already succeeded.
    // Only these observed post-protocol carrier outcomes are qualified for
    // this fixed Go binary. Unknown TLS/codec errors remain test failures.
    eprintln!(
        "GO_WS_RETIREMENT case={} session={sequence} closure={closure:?}",
        case.name
    );
    assert_ws_protocol_phase(closure, case, role);
    match closure.outcome {
        Some(WsRetirementOutcome::PeerEof) => assert_clean_ws_closure(closure, case, role),
        Some(WsRetirementOutcome::Deadline) => {
            assert_eq!(closure.peer_eof_at, None, "{closure:?}");
            let error = closure.retirement_error.as_ref().expect("deadline source");
            assert_eq!(error.kind, std::io::ErrorKind::TimedOut, "{closure:?}");
            assert_eq!(error.source, WsRetirementErrorSource::Io, "{closure:?}");
            assert_eq!(error.raw_os_error, None, "{closure:?}");
        }
        Some(WsRetirementOutcome::IoError) => {
            assert_eq!(closure.peer_eof_at, None, "{closure:?}");
            let error = closure
                .retirement_error
                .as_ref()
                .expect("actual carrier error");
            assert_eq!(error.source, WsRetirementErrorSource::Io, "{closure:?}");
            assert!(
                matches!(error.raw_os_error, Some(10053 | 10054)),
                "{closure:?}"
            );
            assert!(
                matches!(
                    error.kind,
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
                ),
                "{closure:?}"
            );
        }
        other => panic!("unqualified fixed-Go retirement outcome {other:?}: {closure:?}"),
    }
}

pub(super) fn assert_client_direct(records: &[CoreNativeRawSocksSessionRecord], expected: bool) {
    for record in records {
        let io = &record.report.io;
        assert_eq!(io.encryption_direct_read_committed, expected, "{record:?}");
        assert_eq!(io.encryption_direct_write_committed, expected, "{record:?}");
        if expected {
            assert!(io.encryption_direct_read_bytes > 0, "{record:?}");
            // This is successful acceptance by the inner Encryption facade,
            // distinct from peer acknowledgement. Exact application and wire
            // receipts prove the later end-to-end delivery separately.
            assert!(io.encryption_direct_write_accepted_bytes > 0, "{record:?}");
        } else {
            assert_eq!(io.encryption_direct_read_bytes, 0, "{record:?}");
            assert_eq!(io.encryption_direct_write_accepted_bytes, 0, "{record:?}");
        }
    }
}

pub(super) fn finish_server(
    core: CoreInstance,
    case: Case,
    completed: usize,
) -> RawServerAsyncSnapshot {
    finish_server_tls_count(core, case, completed, completed)
}

pub(super) fn finish_server_tls_count(
    core: CoreInstance,
    case: Case,
    completed: usize,
    tls_handshakes: usize,
) -> RawServerAsyncSnapshot {
    finish_server_with_peer(core, case, completed, tls_handshakes, false)
}

pub(super) fn finish_xray_server(
    core: CoreInstance,
    case: Case,
    completed: usize,
) -> RawServerAsyncSnapshot {
    finish_server_with_peer(core, case, completed, completed, true)
}

#[allow(
    clippy::too_many_lines,
    reason = "One terminal audit keeps session, physical retirement and original owner facts together"
)]
fn finish_server_with_peer(
    core: CoreInstance,
    case: Case,
    completed: usize,
    tls_handshakes: usize,
    official: bool,
) -> RawServerAsyncSnapshot {
    let control = core.control();
    let address = core.listener_addrs()[0];
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control.native_vless_server_snapshot().unwrap();
        if snapshot.sessions_completed >= completed && snapshot.session_tasks == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "WS server session drain: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    let snapshot = control.native_vless_server_snapshot().unwrap();
    eprintln!(
        "WS_SERVER_TERMINAL case={} started={} completed={} dispatch_failures={} direct_read={} direct_write={} direct_read_bytes={} direct_write_accepted_bytes={} live_active={} live_io={} tasks_started={} tasks_joined={} configured_network={:?} platform={:?}",
        case.name,
        snapshot.sessions_started,
        snapshot.sessions_completed,
        snapshot.dispatch_failures,
        snapshot.encryption_direct_read_committed,
        snapshot.encryption_direct_write_committed,
        snapshot.encryption_direct_raw_read_bytes,
        snapshot.encryption_direct_raw_write_accepted_bytes,
        snapshot.active,
        snapshot.raw_io,
        snapshot.tasks_started,
        snapshot.tasks_joined,
        report.configured_network(),
        report.platform()
    );
    assert_eq!(
        report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawServerExperimental
    );
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let Some(VlessServerCoreReport::WebSocket(server)) = report.native_vless_server() else {
        panic!("WS server must report its actual transport: {report:?}");
    };
    assert_eq!(server.execution(), RawServerExecution::AsyncShared);
    assert_eq!(server.sessions_completed(), completed, "{server:?}");
    assert_eq!(server.relay_failures(), 0, "{server:?}");
    assert_eq!(snapshot.sessions_started, completed, "{snapshot:?}");
    assert_eq!(snapshot.dispatch_failures, 0, "{snapshot:?}");
    assert_eq!(snapshot.ws_protocol_closes, completed, "{snapshot:?}");
    assert_eq!(
        snapshot
            .ws_retirement_test_observations
            .iter()
            .filter(|closure| closure.protocol_closed_at.is_some())
            .count(),
        completed,
        "{snapshot:?}"
    );
    let failed_before_close = snapshot
        .ws_retirement_test_observations
        .iter()
        .filter(|closure| closure.protocol_closed_at.is_none())
        .count();
    assert_eq!(
        failed_before_close, snapshot.ws_protocol_close_failures,
        "{snapshot:?}"
    );
    for closure in snapshot
        .ws_retirement_test_observations
        .iter()
        .filter(|closure| closure.protocol_closed_at.is_none())
    {
        assert!(closure.first_failure.is_some(), "{closure:?}");
        assert!(
            closure.retired_at.is_none() && closure.outcome.is_none(),
            "{closure:?}"
        );
        assert!(closure.retirement_error.is_none(), "{closure:?}");
    }
    assert_eq!(snapshot.ws_retirements_cancelled, 0, "{snapshot:?}");
    assert_eq!(snapshot.ws_retirements_post_close_data, 0, "{snapshot:?}");
    for (sequence, closure) in snapshot
        .ws_retirement_test_observations
        .iter()
        .filter(|closure| closure.protocol_closed_at.is_some())
        .enumerate()
    {
        if official {
            assert_official_ws_closure(case, sequence, closure, WsRole::Server);
        } else {
            assert_clean_ws_closure(closure, case, WsRole::Server);
        }
    }
    if official {
        assert_eq!(
            snapshot.ws_retirements_peer_eof
                + snapshot.ws_retirement_errors
                + snapshot.ws_retirements_forced,
            completed,
            "{snapshot:?}"
        );
        assert_eq!(
            snapshot.ws_retirements_forced, snapshot.ws_retirements_deadline,
            "{snapshot:?}"
        );
        eprintln!(
            "GO_WS_SERVER_RETIREMENTS case={} sessions={completed} peer_eof={} errors={} deadlines={} first_failure={:?}",
            case.name,
            snapshot.ws_retirements_peer_eof,
            snapshot.ws_retirement_errors,
            snapshot.ws_retirements_deadline,
            snapshot.first_ws_retirement_failure
        );
    } else {
        assert_eq!(snapshot.ws_retirements_peer_eof, completed, "{snapshot:?}");
        assert_eq!(snapshot.ws_retirement_errors, 0, "{snapshot:?}");
        assert_eq!(snapshot.ws_retirements_forced, 0, "{snapshot:?}");
        assert_eq!(snapshot.first_ws_retirement_failure, None, "{snapshot:?}");
    }
    assert_eq!(
        snapshot.tasks_started, snapshot.tasks_finished,
        "{snapshot:?}"
    );
    assert_eq!(
        snapshot.tasks_started, snapshot.tasks_joined,
        "{snapshot:?}"
    );
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.session_tasks,
            snapshot.raw_io,
            snapshot.reserved_active,
            snapshot.reserved_handshakes
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(
        (
            snapshot.bridge_inflight,
            snapshot.bridge_queued,
            snapshot.bridge_active,
            snapshot.bridge_worker_alive
        ),
        (0, 0, 0, 0)
    );
    assert!(
        !snapshot.listener_alive && !snapshot.owner_alive && !snapshot.runtime_alive,
        "{snapshot:?}"
    );
    assert_eq!(
        (
            snapshot.task_panics,
            snapshot.tasks_aborted,
            snapshot.worker_panics
        ),
        (0, 0, 0)
    );
    let buffers = &snapshot.encryption_buffers;
    assert_eq!(
        (
            buffers.handshake_capacity,
            buffers.header_capacity,
            buffers.fill_capacity,
            buffers.facade_bytes,
            buffers.facade_capacity,
            buffers.codec_capacity
        ),
        (0, 0, 0, 0, 0, 0)
    );
    if case.wss {
        assert_eq!(snapshot.tls13_handshakes, tls_handshakes, "{snapshot:?}");
        assert_eq!(
            snapshot.first_negotiated_alpn.as_deref(),
            Some(b"http/1.1".as_slice())
        );
    }
    let network = report.configured_network().unwrap();
    // ServerScopedDialer asks the configured owner only for target lookup,
    // then performs FreedomTcp protect/bind/connect through PlatformNetwork.
    // ConfiguredNetworkReport::dials_succeeded counts OwnerCommand::Dial and
    // is not a target-connect counter for this server path.
    assert!(
        network.lookups_succeeded() > 0,
        "configured hosts were not used: {network:?}"
    );
    assert_eq!(network.lookups_failed(), 0, "{network:?}");
    assert_eq!(
        network.udp_queries(),
        0,
        "business DNS must stay in configured hosts"
    );
    assert_eq!(network.configured_tcp_queries(), 0);
    assert!(
        TcpListener::bind(address).is_ok(),
        "server listener remained owned"
    );
    snapshot
}

pub(super) mod records {
    include!("../vless_raw_vision_record_test_fixtures.rs");
}

#[cfg(test)]
mod closure_assertion_tests {
    use super::*;
    use crate::ws_transport::{WsLocalCloseObservation, WsPeerCloseObservation, WsRetirementError};

    fn closure(boundary: WsProtocolCloseBoundary) -> WsClosureSnapshot {
        let at = Instant::now();
        WsClosureSnapshot {
            local_close: Some(WsLocalCloseObservation {
                code: Some(1000),
                queued_at: at,
                written_at: Some(at),
                flushed_at: Some(at),
            }),
            peer_close: Some(WsPeerCloseObservation {
                code: Some(1000),
                received_at: at,
            }),
            tls: Some(crate::ws_transport::TlsClosureSnapshot {
                local_close_notify_queued_at: Some(at),
                local_close_notify_written_at: Some(at),
                local_close_notify_flushed_at: Some(at),
                peer_close_notify_at: Some(at),
                ..Default::default()
            }),
            protocol_closed_at: Some(at),
            protocol_close_boundary: Some(boundary),
            retired_at: Some(at),
            peer_eof_at: Some(at),
            outcome: Some(WsRetirementOutcome::Deadline),
            retirement_error: Some(WsRetirementError {
                kind: std::io::ErrorKind::TimedOut,
                raw_os_error: None,
                source: WsRetirementErrorSource::Io,
                message: "injected retirement deadline".to_owned(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn tls_notify_boundary_allows_later_native_retirement_failure() {
        let closure = closure(WsProtocolCloseBoundary::TlsCloseNotifyFlushed);
        assert!(closure.local_shutdown_at.is_none());
        assert_ws_protocol_phase(&closure, CASES[1], WsRole::Client);
    }

    #[test]
    #[should_panic(expected = "actual local carrier shutdown")]
    fn carrier_boundary_still_requires_native_shutdown() {
        assert_ws_protocol_phase(
            &closure(WsProtocolCloseBoundary::CarrierShutdown),
            CASES[1],
            WsRole::Server,
        );
    }

    fn clean_closure(boundary: WsProtocolCloseBoundary) -> WsClosureSnapshot {
        let mut snapshot = closure(boundary);
        let at = snapshot.protocol_closed_at.unwrap();
        snapshot.local_shutdown_at = Some(at);
        snapshot.tls.as_mut().unwrap().local_shutdown_at = Some(at);
        snapshot.outcome = Some(WsRetirementOutcome::PeerEof);
        snapshot.retirement_error = None;
        snapshot
    }

    #[test]
    #[should_panic(expected = "configured WS protocol close boundary")]
    fn tls_boundary_cannot_be_reassigned_to_native_shutdown() {
        let snapshot = clean_closure(WsProtocolCloseBoundary::CarrierShutdown);
        assert_clean_ws_closure(&snapshot, CASES[1], WsRole::Client);
    }

    #[test]
    #[should_panic(expected = "configured WS protocol close boundary")]
    fn server_cannot_adopt_the_client_tls_notify_boundary() {
        let snapshot = clean_closure(WsProtocolCloseBoundary::TlsCloseNotifyFlushed);
        assert_clean_ws_closure(&snapshot, CASES[1], WsRole::Server);
    }

    #[test]
    fn configured_boundary_matrix_accepts_matching_observations() {
        for (case, role, expected) in [
            (
                CASES[0],
                WsRole::Client,
                WsProtocolCloseBoundary::CarrierShutdown,
            ),
            (
                CASES[0],
                WsRole::Server,
                WsProtocolCloseBoundary::CarrierShutdown,
            ),
            (
                CASES[1],
                WsRole::Client,
                WsProtocolCloseBoundary::TlsCloseNotifyFlushed,
            ),
            (
                CASES[1],
                WsRole::Server,
                WsProtocolCloseBoundary::CarrierShutdown,
            ),
        ] {
            let mut snapshot = clean_closure(expected);
            if !case.wss {
                snapshot.tls = None;
            }
            assert_eq!(expected_protocol_boundary(case, role), expected);
            assert_clean_ws_closure(&snapshot, case, role);
        }
    }

    #[test]
    #[should_panic(expected = "actual local TLS notify flush")]
    fn tls_boundary_still_requires_notify_flush() {
        let mut closure = closure(WsProtocolCloseBoundary::TlsCloseNotifyFlushed);
        closure.tls.as_mut().unwrap().local_close_notify_flushed_at = None;
        closure.local_shutdown_at = Some(Instant::now());
        assert_ws_protocol_phase(&closure, CASES[1], WsRole::Client);
    }

    #[test]
    #[should_panic(expected = "actual local carrier shutdown")]
    fn clean_physical_close_still_requires_native_shutdown() {
        let mut closure = closure(WsProtocolCloseBoundary::TlsCloseNotifyFlushed);
        closure.outcome = Some(WsRetirementOutcome::PeerEof);
        closure.retirement_error = None;
        assert_clean_ws_closure(&closure, CASES[1], WsRole::Client);
    }
}
