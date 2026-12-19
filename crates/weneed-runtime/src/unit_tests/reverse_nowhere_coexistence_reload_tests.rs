// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Single-Core coexistence and three-mode hot-reload regression tests for
//! `vlessReverse` (`PortalOutboundEndpoint` + `PortalPool` + `BridgePool`) and
//! `nowhereEgress` (`PortalEgressOutbound` + `PortalEgressPool` +
//! `NowhereEgressSupervisor`) sharing one `CoreReloadHost` and
//! `ActiveReversePools` container.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(feature = "udp-relay")]
use std::net::UdpSocket;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_config_adapter::{NativeLifecyclePlan, parse_native_config_json};
use weneed_routing_core::FirstAddress;

use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CorePrepareError,
    CoreReloadHost, CoreReloadOptions, PlatformNetwork, PlatformNetworkCoverage, PreparedCorePlan,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const IO_BOUND: Duration = Duration::from_secs(35);
const LARGE_MUX_FRAME_LEN: usize = 20_480;

const VLESS_UUID_ALPHA: &str = "71717171-7171-4171-8171-717171717101";
const VLESS_UUID_BETA: &str = "71717171-7171-4171-8171-717171717102";
const VLESS_UUID_GAMMA: &str = "71717171-7171-4171-8171-717171717103";

const NOWHERE_KEY_ALPHA: &str = "0123456789abcdef0123456789abcdef";
const NOWHERE_KEY_BETA: &str = "fedcba9876543210fedcba9876543210";
const NOWHERE_KEY_GAMMA: &str = "13579bdf2468ace013579bdf2468ace0";

#[derive(Clone)]
struct SelfSignedTlsMaterial {
    cert_pem: String,
    key_pem: String,
    pin_hex: String,
}

#[derive(Clone, Copy)]
struct CoexistencePorts {
    vless_portal: u16,
    nowhere_portal: u16,
    vless_probe: u16,
    nowhere_probe: u16,
    socks_vless: u16,
    socks_nowhere: u16,
}

#[derive(Clone, Copy)]
struct GenerationSpec<'a> {
    vless_uuid: &'a str,
    nowhere_key: &'a str,
    vless_tcp_target_port: u16,
    nowhere_tcp_target_port: u16,
    #[cfg(feature = "udp-relay")]
    vless_udp_target_port: u16,
    #[cfg(feature = "udp-relay")]
    nowhere_udp_target_port: u16,
}

fn coexistence_host_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll)
        .expect("valid coexistence handshake policy");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll)
        .expect("valid coexistence session policy");
    let listener = SocksListenerPolicy::new(128, 128, poll, Duration::from_secs(10), session)
        .expect("valid coexistence listener policy");
    CoreHostPolicy::new(12, listener, poll, poll, Duration::from_secs(20))
        .expect("valid coexistence CoreHostPolicy")
}

fn sha256_hex(der: &[u8]) -> String {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        panic!("TLS13_AES_128_GCM_SHA256 must be a TLS 1.3 cipher suite");
    };
    let digest = suite.common.hash_provider.hash(der);
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(out, "{byte:02x}").expect("format certificate digest byte");
    }
    out
}

fn encode_pem_block(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = format!("-----BEGIN {label}-----\n");
    for chunk in der.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(first >> 2)]));
        output.push(char::from(
            ALPHABET[usize::from(((first & 3) << 4) | (second >> 4))],
        ));
        output.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((second & 15) << 2) | (third >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(third & 63)])
        } else {
            '='
        });
    }
    write!(output, "\n-----END {label}-----\n").expect("write PEM footer");
    output
}

fn generate_tls_material(dns_name: &str) -> SelfSignedTlsMaterial {
    let generated = rcgen::generate_simple_self_signed(vec![dns_name.to_owned()])
        .expect("generate self-signed Nowhere certificate");
    let cert_der = generated.cert.der();
    SelfSignedTlsMaterial {
        cert_pem: encode_pem_block("CERTIFICATE", cert_der.as_ref()),
        key_pem: encode_pem_block("PRIVATE KEY", &generated.signing_key.serialize_der()),
        pin_hex: sha256_hex(cert_der.as_ref()),
    }
}

fn wait_until(label: &str, timeout: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        thread::park_timeout(Duration::from_millis(15));
    }
    assert!(predicate(), "timed out waiting for {label}");
}

struct TcpTunnelProbe {
    port: u16,
    total_accepted: Arc<AtomicUsize>,
    open_conns: Arc<AtomicUsize>,
    active_sockets: Arc<Mutex<Vec<TcpStream>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl TcpTunnelProbe {
    fn start(target_port: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TcpTunnelProbe");
        listener
            .set_nonblocking(true)
            .expect("set TcpTunnelProbe nonblocking");
        let port = listener
            .local_addr()
            .expect("TcpTunnelProbe local_addr")
            .port();
        let total_accepted = Arc::new(AtomicUsize::new(0));
        let open_conns = Arc::new(AtomicUsize::new(0));
        let active_sockets = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let total_ref = Arc::clone(&total_accepted);
        let open_ref = Arc::clone(&open_conns);
        let sockets_ref = Arc::clone(&active_sockets);
        let stop_ref = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut pumps = Vec::new();
            while !stop_ref.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((inbound, _)) => {
                        if stop_ref.load(Ordering::Acquire) {
                            break;
                        }
                        if inbound.set_nonblocking(false).is_err() {
                            continue;
                        }
                        let Ok(outbound) = TcpStream::connect((Ipv4Addr::LOCALHOST, target_port))
                        else {
                            continue;
                        };
                        let Ok(mut in_read) = inbound.try_clone() else {
                            continue;
                        };
                        let Ok(mut out_write) = outbound.try_clone() else {
                            continue;
                        };
                        if let (Ok(in_ctrl), Ok(out_ctrl)) =
                            (inbound.try_clone(), outbound.try_clone())
                        {
                            let mut guard = sockets_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.push(in_ctrl);
                            guard.push(out_ctrl);
                        }
                        total_ref.fetch_add(1, Ordering::AcqRel);
                        open_ref.fetch_add(1, Ordering::AcqRel);
                        let open_dec = Arc::clone(&open_ref);
                        let mut out_read = outbound;
                        let mut in_write = inbound;
                        let uplink = thread::spawn(move || {
                            drop(io::copy(&mut in_read, &mut out_write));
                            drop(out_write.shutdown(Shutdown::Write));
                        });
                        pumps.push(thread::spawn(move || {
                            drop(io::copy(&mut out_read, &mut in_write));
                            drop(in_write.shutdown(Shutdown::Write));
                            drop(uplink.join());
                            open_dec.fetch_sub(1, Ordering::AcqRel);
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::park_timeout(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
            for pump in pumps {
                drop(pump.join());
            }
        });
        Self {
            port,
            total_accepted,
            open_conns,
            active_sockets,
            stop,
            join: Some(join),
        }
    }

    fn total_accepted(&self) -> usize {
        self.total_accepted.load(Ordering::Acquire)
    }

    fn open_count(&self) -> usize {
        self.open_conns.load(Ordering::Acquire)
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut guard = self
                .active_sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for sock in guard.drain(..) {
                drop(sock.shutdown(Shutdown::Both));
            }
        }
        if let Some(handle) = self.join.take() {
            handle.thread().unpark();
            drop(TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)));
            handle.join().expect("join TcpTunnelProbe accept worker");
        }
    }
}

impl Drop for TcpTunnelProbe {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct TaggedTcpEchoServer {
    addr: SocketAddr,
    frames_echoed: Arc<AtomicUsize>,
    eof_completed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl TaggedTcpEchoServer {
    fn start(tag: [u8; 4]) -> Self {
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TaggedTcpEchoServer");
        listener
            .set_nonblocking(true)
            .expect("set TaggedTcpEchoServer nonblocking");
        let addr = listener
            .local_addr()
            .expect("TaggedTcpEchoServer local_addr");
        let frames_echoed = Arc::new(AtomicUsize::new(0));
        let eof_completed = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let frames_ref = Arc::clone(&frames_echoed);
        let eof_ref = Arc::clone(&eof_completed);
        let stop_ref = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_ref.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let worker_frames = Arc::clone(&frames_ref);
                        let worker_eof = Arc::clone(&eof_ref);
                        workers.push(thread::spawn(move || {
                            serve_tagged_tcp_connection(stream, tag, &worker_frames, &worker_eof);
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::park_timeout(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                drop(worker.join());
            }
        });
        Self {
            addr,
            frames_echoed,
            eof_completed,
            stop,
            join: Some(join),
        }
    }

    fn frames_echoed(&self) -> usize {
        self.frames_echoed.load(Ordering::Acquire)
    }

    fn eof_completed(&self) -> usize {
        self.eof_completed.load(Ordering::Acquire)
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            handle.thread().unpark();
            drop(TcpStream::connect(self.addr));
            handle
                .join()
                .expect("join TaggedTcpEchoServer accept worker");
        }
    }
}

impl Drop for TaggedTcpEchoServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn serve_tagged_tcp_connection(
    mut stream: TcpStream,
    tag: [u8; 4],
    frames_echoed: &AtomicUsize,
    eof_completed: &AtomicUsize,
) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(IO_BOUND)).is_err()
        || stream.set_write_timeout(Some(IO_BOUND)).is_err()
    {
        return;
    }
    loop {
        let mut first = [0_u8; 1];
        match stream.read(&mut first) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let mut second = [0_u8; 1];
                if stream.read_exact(&mut second).is_err() {
                    return;
                }
                let frame_len = usize::from(u16::from_be_bytes([first[0], second[0]]));
                if frame_len == 0 {
                    let mut tail = [0_u8; 6];
                    tail[..2].copy_from_slice(&4_u16.to_be_bytes());
                    tail[2..6].copy_from_slice(&tag);
                    if stream.write_all(&tail).is_ok() && stream.flush().is_ok() {
                        eof_completed.fetch_add(1, Ordering::AcqRel);
                    }
                    drop(stream.shutdown(Shutdown::Write));
                    return;
                }
                let mut payload = vec![0_u8; frame_len];
                if stream.read_exact(&mut payload).is_err() {
                    return;
                }
                let out_len = u16::try_from(tag.len() + payload.len())
                    .expect("tagged echo response fits u16");
                let mut reply = Vec::with_capacity(2 + tag.len() + payload.len());
                reply.extend_from_slice(&out_len.to_be_bytes());
                reply.extend_from_slice(&tag);
                reply.extend_from_slice(&payload);
                if stream.write_all(&reply).is_err() || stream.flush().is_err() {
                    return;
                }
                frames_echoed.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
struct TaggedUdpEchoServer {
    addr: SocketAddr,
    packets_echoed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "udp-relay")]
impl TaggedUdpEchoServer {
    fn start(tag: [u8; 4]) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TaggedUdpEchoServer");
        socket
            .set_nonblocking(true)
            .expect("set TaggedUdpEchoServer nonblocking");
        let addr = socket
            .local_addr()
            .expect("TaggedUdpEchoServer local_addr");
        let packets_echoed = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let packets_ref = Arc::clone(&packets_echoed);
        let stop_ref = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut buf = vec![0_u8; 65_535];
            while !stop_ref.load(Ordering::Acquire) {
                match socket.recv_from(&mut buf) {
                    Ok((len, peer)) => {
                        if stop_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let mut out = Vec::with_capacity(tag.len() + len);
                        out.extend_from_slice(&tag);
                        out.extend_from_slice(&buf[..len]);
                        if socket.send_to(&out, peer).is_ok() {
                            packets_ref.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::park_timeout(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            packets_echoed,
            stop,
            join: Some(join),
        }
    }

    fn packets_echoed(&self) -> usize {
        self.packets_echoed.load(Ordering::Acquire)
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            handle.thread().unpark();
            if let Ok(poke) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
                drop(poke.send_to(b"x", self.addr));
            }
            handle.join().expect("join TaggedUdpEchoServer worker");
        }
    }
}

#[cfg(feature = "udp-relay")]
impl Drop for TaggedUdpEchoServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_single_core_coexistence_doc(
    ports: CoexistencePorts,
    tls: &SelfSignedTlsMaterial,
    spec: GenerationSpec<'_>,
) -> Value {
    let udp_enabled = cfg!(feature = "udp-relay");
    #[allow(
        unused_mut,
        reason = "UDP route rules are appended when feature udp-relay is enabled"
    )]
    let mut rules = vec![
        json!({
            "when": {"inbound": ["socks-vless"]},
            "action": {"type": "route", "outbound": "vless-rev-out"}
        }),
        json!({
            "when": {"inbound": ["socks-nowhere"]},
            "action": {"type": "route", "outbound": "nowhere-egress-out"}
        }),
        json!({
            "when": {"all": [{"inbound": ["vless-bridge"]}, {"network": ["tcp"]}]},
            "action": {
                "type": "route",
                "outbound": "direct",
                "overridePort": spec.vless_tcp_target_port
            }
        }),
        json!({
            "when": {"all": [{"inbound": ["nowhere-egress-in"]}, {"network": ["tcp"]}]},
            "action": {
                "type": "route",
                "outbound": "direct",
                "overridePort": spec.nowhere_tcp_target_port
            }
        }),
    ];
    #[cfg(feature = "udp-relay")]
    {
        rules.push(json!({
            "when": {"all": [{"inbound": ["vless-bridge"]}, {"network": ["udp"]}]},
            "action": {
                "type": "route",
                "outbound": "direct",
                "overridePort": spec.vless_udp_target_port
            }
        }));
        rules.push(json!({
            "when": {"all": [{"inbound": ["nowhere-egress-in"]}, {"network": ["udp"]}]},
            "action": {
                "type": "route",
                "outbound": "direct",
                "overridePort": spec.nowhere_udp_target_port
            }
        }));
    }

    json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "lifecycle": {"startupTimeoutSecs": 30, "shutdownDrainSecs": 0, "reloadDrainSecs": 30}
        },
        "inbound": [
            {
                "tag": "vless-portal",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": ports.vless_portal, "networks": ["tcp"]},
                "settings": {
                    "udpRelay": udp_enabled,
                    "users": [{"uuid": spec.vless_uuid, "name": "reverse-bridge-user"}]
                }
            },
            {
                "tag": "nowhere-portal",
                "protocol": "nowhere",
                "listen": [{"address": "127.0.0.1", "port": ports.nowhere_portal, "networks": ["tcp"]}],
                "settings": {
                    "carriers": ["tls"],
                    "key": spec.nowhere_key,
                    "udpRelay": udp_enabled,
                    "morph": {"enabled": true, "grade": "core", "cipher": "aes-128-ctr"}
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": tls.cert_pem, "key": tls.key_pem}]}
                }
            },
            {
                "tag": "vless-bridge",
                "protocol": "vlessReverse",
                "settings": {
                    "outbound": "vless-upstream",
                    "minWorkers": 1,
                    "maxWorkers": 2,
                    "maxDrainingWorkers": 2,
                    "drainTimeoutSecs": 30,
                    "reconnectIntervalSecs": 1
                }
            },
            {
                "tag": "nowhere-egress-in",
                "protocol": "nowhereEgress",
                "settings": {
                    "outbound": "nowhere-upstream",
                    "tlsPoolMax": 1,
                    "tlsStandbyTtlSecs": 120,
                    "reconnectIntervalSecs": 1
                }
            },
            {
                "tag": "socks-vless",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": ports.socks_vless},
                "settings": {"versions": ["5"], "udpRelay": udp_enabled}
            },
            {
                "tag": "socks-nowhere",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": ports.socks_nowhere},
                "settings": {"versions": ["5"], "udpRelay": udp_enabled}
            }
        ],
        "outbound": [
            {
                "tag": "vless-rev-out",
                "protocol": "vlessReverse",
                "settings": {
                    "inbound": "vless-portal",
                    "users": [spec.vless_uuid],
                    "tcpRelay": true,
                    "udpRelay": udp_enabled,
                    "maxWorkers": 2,
                    "maxDrainingWorkers": 2,
                    "drainTimeoutSecs": 30
                }
            },
            {
                "tag": "nowhere-egress-out",
                "protocol": "nowhereEgress",
                "settings": {
                    "inbound": "nowhere-portal",
                    "tcpRelay": true,
                    "udpRelay": udp_enabled
                }
            },
            {
                "tag": "vless-upstream",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": ports.vless_probe},
                "settings": {"uuid": spec.vless_uuid}
            },
            {
                "tag": "nowhere-upstream",
                "protocol": "nowhere",
                "server": {"address": "127.0.0.1", "port": ports.nowhere_probe},
                "settings": {
                    "carrier": "tls",
                    "key": spec.nowhere_key,
                    "udpRelay": udp_enabled,
                    "morph": {
                        "enabled": true,
                        "grade": "core",
                        "cipher": "aes-128-ctr",
                        "prelude": "fade"
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"trust": {"pinnedCertSha256Only": [tls.pin_hex]}}
                }
            },
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": rules,
            "final": "direct"
        }
    })
}

fn prepare_coexistence_plan(
    doc: &Value,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError> {
    let plan = parse_native_config_json(&doc.to_string()).expect("parse coexistence config JSON");
    let lifecycle = plan.lifecycle();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = coexistence_host_policy().with_config_limits(&plan);
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .prepare()
        .map(|prepared| (prepared, lifecycle))
}

fn start_cohosted_reload_host(
    tls: &SelfSignedTlsMaterial,
    initial_spec: GenerationSpec<'_>,
) -> (CoreReloadHost, CoexistencePorts, TcpTunnelProbe, TcpTunnelProbe) {
    for attempt in 0..16 {
        let vless_portal = crate::test_ports::free_v4_tcp_port();
        let nowhere_portal = crate::test_ports::free_v4_tcp_port();
        let socks_vless = crate::test_ports::free_v4_tcp_port();
        let socks_nowhere = crate::test_ports::free_v4_tcp_port();
        let unique = [vless_portal, nowhere_portal, socks_vless, socks_nowhere];
        if unique
            .iter()
            .enumerate()
            .any(|(idx, port)| unique[idx + 1..].contains(port))
        {
            continue;
        }
        let mut vless_probe = TcpTunnelProbe::start(vless_portal);
        let mut nowhere_probe = TcpTunnelProbe::start(nowhere_portal);
        let ports = CoexistencePorts {
            vless_portal,
            nowhere_portal,
            vless_probe: vless_probe.port,
            nowhere_probe: nowhere_probe.port,
            socks_vless,
            socks_nowhere,
        };
        let doc = build_single_core_coexistence_doc(ports, tls, initial_spec);
        let (prepared, lifecycle) =
            prepare_coexistence_plan(&doc).expect("prepare initial single-Core coexistence plan");
        match prepared.start() {
            Ok(instance) => {
                return (
                    CoreReloadHost::new(instance, lifecycle),
                    ports,
                    vless_probe,
                    nowhere_probe,
                );
            }
            Err(err) => {
                vless_probe.shutdown();
                nowhere_probe.shutdown();
                let rendered = format!("{err:?}");
                let retryable =
                    rendered.contains("AddrInUse") || rendered.contains("PermissionDenied");
                assert!(
                    retryable && attempt < 15,
                    "failed to start single-Core coexistence host: {rendered}"
                );
            }
        }
    }
    panic!("exhausted bind retries starting single-Core coexistence host");
}

fn shutdown_cohosted_reload_host(
    mut host: CoreReloadHost,
    vless_probe: &mut TcpTunnelProbe,
    nowhere_probe: &mut TcpTunnelProbe,
) {
    wait_until("all draining generations retired", IO_BOUND, || {
        host.snapshot().draining_generations == 0
    });
    let snap = host.snapshot();
    assert_eq!(
        snap.retired_failed_generations, 0,
        "retired generation reported failure: {snap:?}"
    );
    assert!(
        snap.last_retired_failure.is_none(),
        "unexpected retired generation failure record: {snap:?}"
    );
    let (_control, report_result) = host.shutdown_and_take_control();
    let report = report_result
        .expect("join active CoreReloadHost supervisor")
        .expect("active CoreRunReport must exist");
    assert!(
        report.is_clean(),
        "single-Core report must be clean: {report:?}"
    );
    assert!(
        report.cleanup_failures().is_empty(),
        "single-Core cleanup failures: {:?}",
        report.cleanup_failures()
    );
    let raw = report
        .native_raw_socks()
        .expect("native_raw_socks report must exist");
    assert!(
        raw.resource_cleanup_clean,
        "native raw cleanup must be clean: {raw:?}"
    );
    assert_eq!(raw.snapshot.active, 0, "active sessions must drain to zero");
    let reverse = raw.listener_tasks.reverse;
    assert_eq!(
        reverse.pools, 4,
        "single Core must retire all 4 reverse pool handles (vlessReverse Portal+Bridge and nowhereEgress Portal+Supervisor): {reverse:?}"
    );
    assert!(
        reverse.clean() && !reverse.deferred,
        "reverse shutdown must be clean and non-deferred: {reverse:?}"
    );
    wait_until("tunnel probes observe zero open physical sockets", IO_BOUND, || {
        vless_probe.open_count() == 0 && nowhere_probe.open_count() == 0
    });
    vless_probe.shutdown();
    nowhere_probe.shutdown();
}

fn try_open_socks5_tcp(socks_port: u16, target: SocketAddr) -> Option<TcpStream> {
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).ok()?;
    client.set_read_timeout(Some(Duration::from_secs(8))).ok()?;
    client
        .set_write_timeout(Some(Duration::from_secs(8)))
        .ok()?;
    client.write_all(&[0x05, 0x01, 0x00]).ok()?;
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).ok()?;
    if method != [0x05, 0x00] {
        return None;
    }
    let SocketAddr::V4(target_v4) = target else {
        panic!("expected IPv4 loopback target");
    };
    let octets = target_v4.ip().octets();
    let [port_hi, port_lo] = target_v4.port().to_be_bytes();
    client
        .write_all(&[
            0x05, 0x01, 0x00, 0x01, octets[0], octets[1], octets[2], octets[3], port_hi, port_lo,
        ])
        .ok()?;
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).ok()?;
    if reply[1] != 0x00 {
        return None;
    }
    client.set_read_timeout(Some(IO_BOUND)).ok()?;
    client.set_write_timeout(Some(IO_BOUND)).ok()?;
    Some(client)
}

fn open_verified_tagged_stream(
    socks_port: u16,
    logical_target: SocketAddr,
    expected_tag: [u8; 4],
    initial_payload: &[u8],
) -> TcpStream {
    let deadline = Instant::now() + IO_BOUND;
    loop {
        if let Some(mut stream) = try_open_socks5_tcp(socks_port, logical_target) {
            exchange_tagged_frame(&mut stream, expected_tag, initial_payload);
            return stream;
        }
        assert!(
            Instant::now() < deadline,
            "timed out establishing SOCKS5 TCP stream on port {socks_port} expecting tag {:?}",
            std::str::from_utf8(&expected_tag).unwrap_or("non-utf8")
        );
        thread::park_timeout(Duration::from_millis(30));
    }
}

fn exchange_tagged_frame(stream: &mut TcpStream, expected_tag: [u8; 4], payload: &[u8]) {
    let len_u16 = u16::try_from(payload.len()).expect("frame payload fits u16");
    let mut header_and_body = Vec::with_capacity(2 + payload.len());
    header_and_body.extend_from_slice(&len_u16.to_be_bytes());
    header_and_body.extend_from_slice(payload);
    stream
        .write_all(&header_and_body)
        .expect("write framed TCP payload");
    stream.flush().expect("flush framed TCP payload");

    let mut resp_len_bytes = [0_u8; 2];
    stream
        .read_exact(&mut resp_len_bytes)
        .expect("read framed TCP response length");
    let resp_len = usize::from(u16::from_be_bytes(resp_len_bytes));
    assert_eq!(
        resp_len,
        expected_tag.len() + payload.len(),
        "unexpected framed TCP response length"
    );
    let mut resp_body = vec![0_u8; resp_len];
    stream
        .read_exact(&mut resp_body)
        .expect("read framed TCP response body");
    assert_eq!(
        &resp_body[..4],
        expected_tag.as_slice(),
        "cross-talk or wrong generation tag: expected {:?}, got {:?}",
        std::str::from_utf8(&expected_tag),
        std::str::from_utf8(&resp_body[..4])
    );
    assert_eq!(
        &resp_body[4..],
        payload,
        "echoed TCP frame payload mismatch"
    );
}

fn finish_tagged_stream_cleanly(mut stream: TcpStream, expected_tag: [u8; 4]) {
    stream
        .write_all(&0_u16.to_be_bytes())
        .expect("write zero-length stream completion frame");
    stream
        .flush()
        .expect("flush zero-length stream completion frame");
    let mut tail = [0_u8; 6];
    stream
        .read_exact(&mut tail)
        .expect("read 6-byte tagged completion frame");
    assert_eq!(
        &tail[..2],
        &4_u16.to_be_bytes(),
        "invalid completion frame length"
    );
    assert_eq!(
        &tail[2..6],
        expected_tag.as_slice(),
        "unexpected completion tag: expected {:?}, got {:?}",
        std::str::from_utf8(&expected_tag),
        std::str::from_utf8(&tail[2..6])
    );
    drop(stream.shutdown(Shutdown::Write));
    let mut trailing = Vec::new();
    stream
        .read_to_end(&mut trailing)
        .expect("await clean server-side EOF after completion frame");
    assert!(
        trailing.is_empty(),
        "unexpected trailing bytes after completion frame: {}",
        trailing.len()
    );
}

fn patterned_payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|idx| {
            let mixed = (idx.wrapping_mul(131).wrapping_add(usize::from(seed))) & 0xff;
            u8::try_from(mixed).expect("masked byte fits u8")
        })
        .collect()
}

#[cfg(feature = "udp-relay")]
fn encode_socks5_udp_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(v4) = target else {
        panic!("expected IPv4 UDP target");
    };
    let mut packet = Vec::with_capacity(10 + payload.len());
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    packet.extend_from_slice(&v4.ip().octets());
    packet.extend_from_slice(&v4.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

#[cfg(feature = "udp-relay")]
fn decode_socks5_udp_packet(frame: &[u8]) -> (SocketAddr, &[u8]) {
    assert!(
        frame.len() >= 10,
        "SOCKS5 UDP frame shorter than 10-byte IPv4 header: {}",
        frame.len()
    );
    assert_eq!(&frame[..4], &[0x00, 0x00, 0x00, 0x01]);
    let ip = Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]);
    let port = u16::from_be_bytes([frame[8], frame[9]]);
    (SocketAddr::from((ip, port)), &frame[10..])
}

#[cfg(feature = "udp-relay")]
fn open_socks5_udp_associate(socks_port: u16) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))
        .expect("connect SOCKS5 UDP ASSOCIATE control stream");
    control
        .set_read_timeout(Some(IO_BOUND))
        .expect("set SOCKS5 UDP control read timeout");
    control
        .set_write_timeout(Some(IO_BOUND))
        .expect("set SOCKS5 UDP control write timeout");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .expect("write SOCKS5 UDP greeting");
    let mut method = [0_u8; 2];
    control
        .read_exact(&mut method)
        .expect("read SOCKS5 UDP greeting reply");
    assert_eq!(method, [0x05, 0x00]);

    let client_udp =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client SOCKS5 UDP socket");
    client_udp
        .set_read_timeout(Some(Duration::from_millis(2500)))
        .expect("set client SOCKS5 UDP read timeout");
    client_udp
        .set_write_timeout(Some(IO_BOUND))
        .expect("set client SOCKS5 UDP write timeout");

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .expect("write SOCKS5 UDP ASSOCIATE request");
    let mut reply = [0_u8; 10];
    control
        .read_exact(&mut reply)
        .expect("read SOCKS5 UDP ASSOCIATE reply");
    assert_eq!(reply[1], 0x00, "SOCKS5 UDP ASSOCIATE rejected: {reply:?}");
    assert_eq!(reply[3], 0x01, "expected IPv4 BND.ADDR");
    let advertised_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let relay_ip = if advertised_ip.is_unspecified() {
        Ipv4Addr::LOCALHOST
    } else {
        advertised_ip
    };
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
    (control, client_udp, SocketAddr::from((relay_ip, relay_port)))
}

#[cfg(feature = "udp-relay")]
fn verify_tagged_socks5_udp(
    socks_port: u16,
    logical_target: SocketAddr,
    expected_tag: [u8; 4],
    payload: &[u8],
) {
    let deadline = Instant::now() + IO_BOUND;
    let frame = encode_socks5_udp_packet(logical_target, payload);
    let mut recv_buf = vec![0_u8; 8192];
    loop {
        let (_control, client_udp, relay_addr) = open_socks5_udp_associate(socks_port);
        if client_udp.send_to(&frame, relay_addr).is_ok()
            && let Ok((len, _)) = client_udp.recv_from(&mut recv_buf)
        {
            let (seen_source, body) = decode_socks5_udp_packet(&recv_buf[..len]);
            assert_eq!(
                seen_source, logical_target,
                "SOCKS5 UDP source address restoration mismatch"
            );
            assert_eq!(body.len(), expected_tag.len() + payload.len());
            assert_eq!(
                &body[..4],
                expected_tag.as_slice(),
                "UDP cross-talk or wrong generation tag: expected {:?}, got {:?}",
                std::str::from_utf8(&expected_tag),
                std::str::from_utf8(&body[..4])
            );
            assert_eq!(&body[4..], payload, "echoed UDP payload mismatch");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out awaiting tagged SOCKS5 UDP reply on port {socks_port}"
        );
        thread::park_timeout(Duration::from_millis(25));
    }
}

#[test]
fn single_core_vless_reverse_and_nowhere_egress_coexist_without_cross_talk() {
    let tls = generate_tls_material("single-core-coexist.example");
    let mut vless_tcp = TaggedTcpEchoServer::start(*b"VLCO");
    let mut nowhere_tcp = TaggedTcpEchoServer::start(*b"NWCO");
    #[cfg(feature = "udp-relay")]
    let mut vless_udp = TaggedUdpEchoServer::start(*b"VLUD");
    #[cfg(feature = "udp-relay")]
    let mut nowhere_udp = TaggedUdpEchoServer::start(*b"NWUD");

    let initial_spec = GenerationSpec {
        vless_uuid: VLESS_UUID_ALPHA,
        nowhere_key: NOWHERE_KEY_ALPHA,
        vless_tcp_target_port: vless_tcp.addr.port(),
        nowhere_tcp_target_port: nowhere_tcp.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: vless_udp.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: nowhere_udp.addr.port(),
    };
    let (host, ports, mut vless_probe, mut nowhere_probe) =
        start_cohosted_reload_host(&tls, initial_spec);
    wait_until("both reverse tunnels registered in single Core", IO_BOUND, || {
        vless_probe.open_count() == 1 && nowhere_probe.open_count() == 1
    });

    let mut workers = Vec::new();
    for lane in 0..4_u8 {
        let vless_socks = ports.socks_vless;
        let logical_tcp = vless_tcp.addr;
        workers.push(thread::spawn(move || {
            let mut stream = open_verified_tagged_stream(
                vless_socks,
                logical_tcp,
                *b"VLCO",
                &patterned_payload(lane.wrapping_add(10), 512),
            );
            let large = patterned_payload(lane.wrapping_add(20), LARGE_MUX_FRAME_LEN);
            exchange_tagged_frame(&mut stream, *b"VLCO", &large);
            finish_tagged_stream_cleanly(stream, *b"VLCO");
        }));

        let nowhere_socks = ports.socks_nowhere;
        let logical_nw_tcp = nowhere_tcp.addr;
        workers.push(thread::spawn(move || {
            let mut stream = open_verified_tagged_stream(
                nowhere_socks,
                logical_nw_tcp,
                *b"NWCO",
                &patterned_payload(lane.wrapping_add(90), 512),
            );
            let large = patterned_payload(lane.wrapping_add(110), LARGE_MUX_FRAME_LEN);
            exchange_tagged_frame(&mut stream, *b"NWCO", &large);
            finish_tagged_stream_cleanly(stream, *b"NWCO");
        }));
    }
    #[cfg(feature = "udp-relay")]
    for lane in 0..3_u8 {
        let vless_socks = ports.socks_vless;
        let logical_vless_udp = vless_udp.addr;
        workers.push(thread::spawn(move || {
            let payload = patterned_payload(lane.wrapping_add(150), 1200);
            verify_tagged_socks5_udp(vless_socks, logical_vless_udp, *b"VLUD", &payload);
        }));

        let nowhere_socks = ports.socks_nowhere;
        let logical_nw_udp = nowhere_udp.addr;
        workers.push(thread::spawn(move || {
            let payload = patterned_payload(lane.wrapping_add(190), 1200);
            verify_tagged_socks5_udp(nowhere_socks, logical_nw_udp, *b"NWUD", &payload);
        }));
    }

    let results: Vec<thread::Result<()>> =
        workers.into_iter().map(thread::JoinHandle::join).collect();
    for result in results {
        result.expect("concurrent coexistence client worker");
    }
    assert_eq!(vless_tcp.frames_echoed(), 8);
    assert_eq!(vless_tcp.eof_completed(), 4);
    assert_eq!(nowhere_tcp.frames_echoed(), 8);
    assert_eq!(nowhere_tcp.eof_completed(), 4);
    #[cfg(feature = "udp-relay")]
    {
        assert!(vless_udp.packets_echoed() >= 3);
        assert!(nowhere_udp.packets_echoed() >= 3);
    }

    shutdown_cohosted_reload_host(host, &mut vless_probe, &mut nowhere_probe);
    vless_tcp.shutdown();
    nowhere_tcp.shutdown();
    #[cfg(feature = "udp-relay")]
    {
        vless_udp.shutdown();
        nowhere_udp.shutdown();
    }
}

#[test]
fn single_core_reload_vless_reverse_only_reuses_nowhere_egress_and_drains_old_vless_pool() {
    let tls = generate_tls_material("vless-only-reload.example");
    let mut vless_tcp_alpha = TaggedTcpEchoServer::start(*b"VG01");
    let mut vless_tcp_beta = TaggedTcpEchoServer::start(*b"VG02");
    let mut nowhere_tcp = TaggedTcpEchoServer::start(*b"NG01");
    #[cfg(feature = "udp-relay")]
    let mut vless_udp_alpha = TaggedUdpEchoServer::start(*b"VU01");
    #[cfg(feature = "udp-relay")]
    let mut vless_udp_beta = TaggedUdpEchoServer::start(*b"VU02");
    #[cfg(feature = "udp-relay")]
    let mut nowhere_udp = TaggedUdpEchoServer::start(*b"NU01");

    let initial_spec = GenerationSpec {
        vless_uuid: VLESS_UUID_ALPHA,
        nowhere_key: NOWHERE_KEY_ALPHA,
        vless_tcp_target_port: vless_tcp_alpha.addr.port(),
        nowhere_tcp_target_port: nowhere_tcp.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: vless_udp_alpha.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: nowhere_udp.addr.port(),
    };
    let (mut host, ports, mut vless_probe, mut nowhere_probe) =
        start_cohosted_reload_host(&tls, initial_spec);
    wait_until("initial workers registered", IO_BOUND, || {
        vless_probe.open_count() == 1 && nowhere_probe.open_count() == 1
    });

    let mut vless_inflight = open_verified_tagged_stream(
        ports.socks_vless,
        vless_tcp_alpha.addr,
        *b"VG01",
        b"vless-before-reload",
    );
    let mut nowhere_inflight = open_verified_tagged_stream(
        ports.socks_nowhere,
        nowhere_tcp.addr,
        *b"NG01",
        b"nowhere-before-vless-reload",
    );
    wait_until("Nowhere Hydra +1 standby replenished", IO_BOUND, || {
        nowhere_probe.open_count() == 2
    });
    let nowhere_accepted_before = nowhere_probe.total_accepted();
    assert_eq!(vless_probe.total_accepted(), 1);

    // Reload ONLY `vlessReverse` (UUID ALPHA -> BETA, target VG01 -> VG02); `nowhereEgress` unchanged.
    let reloaded_vless_spec = GenerationSpec {
        vless_uuid: VLESS_UUID_BETA,
        vless_tcp_target_port: vless_tcp_beta.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: vless_udp_beta.addr.port(),
        ..initial_spec
    };
    let candidate_doc = build_single_core_coexistence_doc(ports, &tls, reloaded_vless_spec);
    let snap = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_coexistence_plan(&candidate_doc)
        })
        .expect("reload vlessReverse only in single Core");
    assert_eq!(snap.config_gen, 2);
    assert_eq!(
        snap.draining_generations, 1,
        "initial generation must stay draining while in-flight streams remain open"
    );

    // `nowhereEgress` pool and physical TLS sockets must stay 100% reused without reconnect/drop.
    assert_eq!(
        nowhere_probe.total_accepted(),
        nowhere_accepted_before,
        "unchanged nowhereEgress pool must not re-dial during vlessReverse-only reload"
    );
    assert_eq!(
        nowhere_probe.open_count(),
        2,
        "unchanged nowhereEgress active + standby TLS connections must stay open across reload"
    );
    exchange_tagged_frame(&mut nowhere_inflight, *b"NG01", b"nowhere-unbroken-during-reload");

    // New `vlessReverse` pool establishes alongside the draining worker and serves post-reload traffic.
    wait_until("new vlessReverse worker connected alongside draining worker", IO_BOUND, || {
        vless_probe.total_accepted() == 2 && vless_probe.open_count() == 2
    });
    let mut vless_post_reload = open_verified_tagged_stream(
        ports.socks_vless,
        vless_tcp_alpha.addr,
        *b"VG02",
        b"vless-post-reload-new-pool",
    );
    let mut nowhere_post_reload = open_verified_tagged_stream(
        ports.socks_nowhere,
        nowhere_tcp.addr,
        *b"NG01",
        b"nowhere-post-reload-reused-standby",
    );
    #[cfg(feature = "udp-relay")]
    {
        verify_tagged_socks5_udp(ports.socks_vless, vless_udp_alpha.addr, *b"VU02", b"udp-vless-beta");
        verify_tagged_socks5_udp(ports.socks_nowhere, nowhere_udp.addr, *b"NU01", b"udp-nw-reused");
    }

    // Old `vlessReverse` in-flight stream completes multi-chunk work and half-closes cleanly in order.
    let large_inflight = patterned_payload(0x31, LARGE_MUX_FRAME_LEN);
    exchange_tagged_frame(&mut vless_inflight, *b"VG01", &large_inflight);
    exchange_tagged_frame(&mut vless_post_reload, *b"VG02", &large_inflight);
    finish_tagged_stream_cleanly(vless_inflight, *b"VG01");
    finish_tagged_stream_cleanly(nowhere_inflight, *b"NG01");

    wait_until("draining generation retired and old VLESS worker closed", IO_BOUND, || {
        host.snapshot().draining_generations == 0 && vless_probe.open_count() == 1
    });
    assert_eq!(host.snapshot().retired_generations, 1);
    assert_eq!(host.snapshot().retired_failed_generations, 0);

    // Both Generation 2 streams (adopted nowhereEgress + new vlessReverse) survive Gen 1 retirement.
    exchange_tagged_frame(&mut nowhere_post_reload, *b"NG01", b"nowhere-after-gen1-retired");
    exchange_tagged_frame(&mut vless_post_reload, *b"VG02", b"vless-after-gen1-retired");
    finish_tagged_stream_cleanly(nowhere_post_reload, *b"NG01");
    finish_tagged_stream_cleanly(vless_post_reload, *b"VG02");

    shutdown_cohosted_reload_host(host, &mut vless_probe, &mut nowhere_probe);
    vless_tcp_alpha.shutdown();
    vless_tcp_beta.shutdown();
    nowhere_tcp.shutdown();
    #[cfg(feature = "udp-relay")]
    {
        vless_udp_alpha.shutdown();
        vless_udp_beta.shutdown();
        nowhere_udp.shutdown();
    }
}

#[test]
fn single_core_reload_nowhere_egress_only_reuses_vless_reverse_and_drains_old_nowhere_pool() {
    let tls = generate_tls_material("nowhere-only-reload.example");
    let mut vless_tcp = TaggedTcpEchoServer::start(*b"VG01");
    let mut nowhere_tcp_alpha = TaggedTcpEchoServer::start(*b"NG01");
    let mut nowhere_tcp_beta = TaggedTcpEchoServer::start(*b"NG02");
    #[cfg(feature = "udp-relay")]
    let mut vless_udp = TaggedUdpEchoServer::start(*b"VU01");
    #[cfg(feature = "udp-relay")]
    let mut nowhere_udp_alpha = TaggedUdpEchoServer::start(*b"NU01");
    #[cfg(feature = "udp-relay")]
    let mut nowhere_udp_beta = TaggedUdpEchoServer::start(*b"NU02");

    let initial_spec = GenerationSpec {
        vless_uuid: VLESS_UUID_ALPHA,
        nowhere_key: NOWHERE_KEY_ALPHA,
        vless_tcp_target_port: vless_tcp.addr.port(),
        nowhere_tcp_target_port: nowhere_tcp_alpha.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: vless_udp.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: nowhere_udp_alpha.addr.port(),
    };
    let (mut host, ports, mut vless_probe, mut nowhere_probe) =
        start_cohosted_reload_host(&tls, initial_spec);
    wait_until("initial workers registered", IO_BOUND, || {
        vless_probe.open_count() == 1 && nowhere_probe.open_count() == 1
    });

    let mut vless_inflight = open_verified_tagged_stream(
        ports.socks_vless,
        vless_tcp.addr,
        *b"VG01",
        b"vless-before-nowhere-reload",
    );
    let mut nowhere_inflight = open_verified_tagged_stream(
        ports.socks_nowhere,
        nowhere_tcp_alpha.addr,
        *b"NG01",
        b"nowhere-before-reload",
    );
    wait_until("Nowhere Hydra +1 standby replenished", IO_BOUND, || {
        nowhere_probe.open_count() == 2
    });
    assert_eq!(vless_probe.total_accepted(), 1);
    assert_eq!(vless_probe.open_count(), 1);

    // Reload ONLY `nowhereEgress` (SharedKey ALPHA -> BETA, target NG01 -> NG02); `vlessReverse` unchanged.
    let reloaded_nowhere_spec = GenerationSpec {
        nowhere_key: NOWHERE_KEY_BETA,
        nowhere_tcp_target_port: nowhere_tcp_beta.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: nowhere_udp_beta.addr.port(),
        ..initial_spec
    };
    let candidate_doc = build_single_core_coexistence_doc(ports, &tls, reloaded_nowhere_spec);
    let snap = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_coexistence_plan(&candidate_doc)
        })
        .expect("reload nowhereEgress only in single Core");
    assert_eq!(snap.config_gen, 2);
    assert_eq!(snap.draining_generations, 1);

    // `vlessReverse` pool and single physical Mux worker must stay 100% reused without reconnect.
    assert_eq!(
        vless_probe.total_accepted(),
        1,
        "unchanged vlessReverse pool must not dial a new worker during nowhereEgress-only reload"
    );
    assert_eq!(
        vless_probe.open_count(),
        1,
        "unchanged vlessReverse physical worker must remain continuously open"
    );
    exchange_tagged_frame(&mut vless_inflight, *b"VG01", b"vless-unbroken-during-reload");

    // Post-reload VLESS stream multiplexes onto the exact same worker; new Nowhere pool serves NG02.
    let mut vless_post_reload = open_verified_tagged_stream(
        ports.socks_vless,
        vless_tcp.addr,
        *b"VG01",
        b"vless-post-reload-same-worker",
    );
    assert_eq!(
        vless_probe.total_accepted(),
        1,
        "post-reload vlessReverse traffic must multiplex over the adopted physical worker"
    );
    let mut nowhere_post_reload = open_verified_tagged_stream(
        ports.socks_nowhere,
        nowhere_tcp_alpha.addr,
        *b"NG02",
        b"nowhere-post-reload-new-pool",
    );
    #[cfg(feature = "udp-relay")]
    {
        verify_tagged_socks5_udp(ports.socks_vless, vless_udp.addr, *b"VU01", b"udp-vless-reused");
        verify_tagged_socks5_udp(
            ports.socks_nowhere,
            nowhere_udp_alpha.addr,
            *b"NU02",
            b"udp-nowhere-beta",
        );
    }

    // Old `nowhereEgress` stream completes multi-chunk work and half-closes cleanly in order.
    let large_inflight = patterned_payload(0x52, LARGE_MUX_FRAME_LEN);
    exchange_tagged_frame(&mut nowhere_inflight, *b"NG01", &large_inflight);
    exchange_tagged_frame(&mut nowhere_post_reload, *b"NG02", &large_inflight);
    finish_tagged_stream_cleanly(nowhere_inflight, *b"NG01");
    finish_tagged_stream_cleanly(vless_inflight, *b"VG01");

    wait_until("draining generation retired and old Nowhere standbys closed", IO_BOUND, || {
        host.snapshot().draining_generations == 0 && nowhere_probe.open_count() == 2
    });
    assert_eq!(host.snapshot().retired_generations, 1);
    assert_eq!(host.snapshot().retired_failed_generations, 0);
    assert_eq!(
        vless_probe.total_accepted(),
        1,
        "adopted vlessReverse worker must survive Generation 1 retirement without reconnecting"
    );
    assert_eq!(vless_probe.open_count(), 1);

    exchange_tagged_frame(&mut vless_post_reload, *b"VG01", b"vless-after-gen1-retired");
    exchange_tagged_frame(&mut nowhere_post_reload, *b"NG02", b"nowhere-after-gen1-retired");
    finish_tagged_stream_cleanly(vless_post_reload, *b"VG01");
    finish_tagged_stream_cleanly(nowhere_post_reload, *b"NG02");

    shutdown_cohosted_reload_host(host, &mut vless_probe, &mut nowhere_probe);
    vless_tcp.shutdown();
    nowhere_tcp_alpha.shutdown();
    nowhere_tcp_beta.shutdown();
    #[cfg(feature = "udp-relay")]
    {
        vless_udp.shutdown();
        nowhere_udp_alpha.shutdown();
        nowhere_udp_beta.shutdown();
    }
}

#[test]
fn single_core_simultaneous_vless_reverse_and_nowhere_egress_reload_drains_and_converges_in_order()
{
    let tls = generate_tls_material("simultaneous-reload.example");
    let mut vless_tcp_old = TaggedTcpEchoServer::start(*b"VG01");
    let mut vless_tcp_new = TaggedTcpEchoServer::start(*b"VG03");
    let mut nowhere_tcp_old = TaggedTcpEchoServer::start(*b"NG01");
    let mut nowhere_tcp_new = TaggedTcpEchoServer::start(*b"NG03");
    #[cfg(feature = "udp-relay")]
    let mut vless_udp_old = TaggedUdpEchoServer::start(*b"VU01");
    #[cfg(feature = "udp-relay")]
    let mut vless_udp_new = TaggedUdpEchoServer::start(*b"VU03");
    #[cfg(feature = "udp-relay")]
    let mut nowhere_udp_old = TaggedUdpEchoServer::start(*b"NU01");
    #[cfg(feature = "udp-relay")]
    let mut nowhere_udp_new = TaggedUdpEchoServer::start(*b"NU03");

    let initial_spec = GenerationSpec {
        vless_uuid: VLESS_UUID_ALPHA,
        nowhere_key: NOWHERE_KEY_ALPHA,
        vless_tcp_target_port: vless_tcp_old.addr.port(),
        nowhere_tcp_target_port: nowhere_tcp_old.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: vless_udp_old.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: nowhere_udp_old.addr.port(),
    };
    let (mut host, ports, mut vless_probe, mut nowhere_probe) =
        start_cohosted_reload_host(&tls, initial_spec);
    wait_until("initial workers registered", IO_BOUND, || {
        vless_probe.open_count() == 1 && nowhere_probe.open_count() == 1
    });

    let mut vless_old_stream = open_verified_tagged_stream(
        ports.socks_vless,
        vless_tcp_old.addr,
        *b"VG01",
        b"vless-open-before-simultaneous-reload",
    );
    let mut nowhere_old_stream = open_verified_tagged_stream(
        ports.socks_nowhere,
        nowhere_tcp_old.addr,
        *b"NG01",
        b"nowhere-open-before-simultaneous-reload",
    );
    wait_until("Nowhere Hydra +1 standby replenished", IO_BOUND, || {
        nowhere_probe.open_count() == 2
    });

    // Simultaneously rotate BOTH `vlessReverse` (ALPHA -> GAMMA) and `nowhereEgress` (ALPHA -> GAMMA).
    let simultaneous_spec = GenerationSpec {
        vless_uuid: VLESS_UUID_GAMMA,
        nowhere_key: NOWHERE_KEY_GAMMA,
        vless_tcp_target_port: vless_tcp_new.addr.port(),
        nowhere_tcp_target_port: nowhere_tcp_new.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: vless_udp_new.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: nowhere_udp_new.addr.port(),
    };
    let candidate_doc = build_single_core_coexistence_doc(ports, &tls, simultaneous_spec);
    let snap = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_coexistence_plan(&candidate_doc)
        })
        .expect("simultaneously reload both vlessReverse and nowhereEgress");
    assert_eq!(snap.config_gen, 2);
    assert_eq!(snap.draining_generations, 1);

    // Both new pools establish and serve concurrent post-reload traffic while both old streams remain open.
    let mut vless_new_stream = open_verified_tagged_stream(
        ports.socks_vless,
        vless_tcp_old.addr,
        *b"VG03",
        b"vless-post-simultaneous-reload",
    );
    let mut nowhere_new_stream = open_verified_tagged_stream(
        ports.socks_nowhere,
        nowhere_tcp_old.addr,
        *b"NG03",
        b"nowhere-post-simultaneous-reload",
    );
    #[cfg(feature = "udp-relay")]
    {
        verify_tagged_socks5_udp(ports.socks_vless, vless_udp_old.addr, *b"VU03", b"udp-vless-gamma");
        verify_tagged_socks5_udp(
            ports.socks_nowhere,
            nowhere_udp_old.addr,
            *b"NU03",
            b"udp-nowhere-gamma",
        );
    }

    // All 4 active streams (2 draining old pools + 2 active new pools) relay large frames without interference.
    let large_payload = patterned_payload(0x73, LARGE_MUX_FRAME_LEN);
    exchange_tagged_frame(&mut vless_old_stream, *b"VG01", &large_payload);
    exchange_tagged_frame(&mut nowhere_old_stream, *b"NG01", &large_payload);
    exchange_tagged_frame(&mut vless_new_stream, *b"VG03", &large_payload);
    exchange_tagged_frame(&mut nowhere_new_stream, *b"NG03", &large_payload);

    // Ordered staggered drain: finish `vless_old_stream` first; Generation 1 must continue protecting `nowhere_old_stream`.
    finish_tagged_stream_cleanly(vless_old_stream, *b"VG01");
    assert_eq!(
        host.snapshot().draining_generations,
        1,
        "draining generation must remain alive until remaining nowhereEgress stream finishes"
    );
    exchange_tagged_frame(
        &mut nowhere_old_stream,
        *b"NG01",
        b"nowhere-still-alive-after-vless-stream-closed",
    );

    // Complete `nowhere_old_stream`: Generation 1 now retires both old pools cleanly.
    finish_tagged_stream_cleanly(nowhere_old_stream, *b"NG01");
    wait_until("both old reverse pools drained and retired", IO_BOUND, || {
        host.snapshot().draining_generations == 0
            && vless_probe.open_count() == 1
            && nowhere_probe.open_count() == 2
    });
    assert_eq!(host.snapshot().retired_generations, 1);
    assert_eq!(host.snapshot().retired_failed_generations, 0);

    // Post-retirement verification on both Generation 2 pools.
    exchange_tagged_frame(&mut vless_new_stream, *b"VG03", b"vless-gamma-steady");
    exchange_tagged_frame(&mut nowhere_new_stream, *b"NG03", b"nowhere-gamma-steady");
    finish_tagged_stream_cleanly(vless_new_stream, *b"VG03");
    finish_tagged_stream_cleanly(nowhere_new_stream, *b"NG03");

    shutdown_cohosted_reload_host(host, &mut vless_probe, &mut nowhere_probe);
    vless_tcp_old.shutdown();
    vless_tcp_new.shutdown();
    nowhere_tcp_old.shutdown();
    nowhere_tcp_new.shutdown();
    #[cfg(feature = "udp-relay")]
    {
        vless_udp_old.shutdown();
        vless_udp_new.shutdown();
        nowhere_udp_old.shutdown();
        nowhere_udp_new.shutdown();
    }
}
