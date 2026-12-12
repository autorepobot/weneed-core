// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
#[cfg(feature = "tun-tcp")]
use std::net::{SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "tun-tcp")]
use base64ct::{Base64, Encoding};
use serde_json::json;
#[cfg(feature = "tun-tcp")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcpStream;
use weneed_config_adapter::{NativeLifecyclePlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
#[cfg(feature = "tun-tcp")]
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
#[cfg(feature = "tun-tcp")]
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};
#[cfg(feature = "tun-tcp")]
use weneed_vision_core::{FrameEncoder, VisionCommand, VisionFrameDecoder};
#[cfg(feature = "tun-tcp")]
use weneed_vless_session::{OutboundSession, RequestMetadata};
#[cfg(feature = "tun-tcp")]
use weneed_vless_wire::{Command, HeaderAddons};

#[cfg(feature = "tun-tcp")]
use crate::outbound_mux_pool::{encode_forward_mux_frame, read_forward_mux_frame};
#[cfg(feature = "tun-tcp")]
use crate::tun_core::PreparedTunCore;
#[cfg(feature = "tun-tcp")]
use crate::vless_reverse::{MUX_OPT_DATA, MuxAddr, MuxFrame, MuxNet, MuxStatus, MuxTarget};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstanceBuilder,
    CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy,
    PlatformNetwork, PlatformNetworkCoverage, PreparedCorePlan,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

#[cfg(feature = "tun-tcp")]
const TUN_MTU: usize = 1500;
#[cfg(feature = "tun-tcp")]
const TEST_BOUND: Duration = Duration::from_secs(12);

#[cfg(feature = "tun-tcp")]
fn pem_encode(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;
    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("NoDns literal-only resolver"))
    }
}

fn free_v4_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn permissive_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(8), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(15), poll).unwrap();
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(5), session).unwrap();
    CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(10))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(10),
            max_connections: 1,
            max_streams_per_connection: 32,
        })
}

fn prepare_native_core_plan(
    cfg_json: &str,
    vless_client: Option<CoreVlessClientConfig>,
) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let plan = parse_native_config_json(cfg_json)
        .unwrap_or_else(|err| panic!("config parse failed: {err}\ncfg:\n{cfg_json}"));
    let lifecycle = plan.lifecycle();
    let prep = if plan.dns().is_some() {
        let mut builder = ConfiguredCoreInstanceBuilder::new(
            plan,
            FirstAddress,
            permissive_platform(),
            test_policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
        if let Some(client) = vless_client {
            builder = builder.with_vless_client(client);
        }
        builder.prepare().unwrap()
    } else {
        let mut builder = CoreInstanceBuilder::new(
            plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
        if let Some(client) = vless_client {
            builder = builder.with_vless_client(client);
        }
        builder.prepare().unwrap()
    };
    (prep, lifecycle)
}

fn start_native_core(
    cfg_json: &str,
    vless_client: Option<CoreVlessClientConfig>,
) -> crate::CoreInstance {
    let (prep, _) = prepare_native_core_plan(cfg_json, vless_client);
    prep.start().unwrap()
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let workers = Arc::new(Mutex::new(Vec::<thread::JoinHandle<()>>::new()));
        let workers_ref = Arc::clone(&workers);
        let join = thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .name("mux-test-tcp-echo".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            let h = thread::Builder::new()
                                .stack_size(8 * 1024 * 1024)
                                .spawn(move || {
                                    let mut buf = [0u8; 8192];
                                    loop {
                                        match stream.read(&mut buf) {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if stream.write_all(&buf[..n]).is_err()
                                                    || stream.flush().is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                })
                                .unwrap();
                            workers_ref.lock().unwrap().push(h);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                for h in workers_ref.lock().unwrap().drain(..) {
                    let _ = h.join();
                }
            })
            .unwrap();
        Self {
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for EchoTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct CountingForwarder {
    listen_port: u16,
    accepted: Arc<AtomicUsize>,
    stop: CancellationToken,
    thread: Option<thread::JoinHandle<()>>,
}

impl CountingForwarder {
    fn start(target_port: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_ref = Arc::clone(&accepted);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let handle = thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .name("mux-test-counting-fwd".to_owned())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let mut workers = tokio::task::JoinSet::new();
                    loop {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            res = listener.accept() => {
                                let Ok((mut client, _)) = res else { break };
                                accepted_ref.fetch_add(1, Ordering::AcqRel);
                                workers.spawn(async move {
                                    if let Ok(mut server) = TokioTcpStream::connect((Ipv4Addr::LOCALHOST, target_port)).await {
                                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                                    }
                                });
                            }
                        }
                    }
                    workers.abort_all();
                    while workers.join_next().await.is_some() {}
                });
            })
            .unwrap();
        Self {
            listen_port,
            accepted,
            stop,
            thread: Some(handle),
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::Acquire)
    }
}

impl Drop for CountingForwarder {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "tun-tcp")]
type RecordedUdpPeers = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

#[cfg(feature = "tun-tcp")]
struct UdpPeerRecorder {
    target: SocketAddrV4,
    peers: RecordedUdpPeers,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "tun-tcp")]
impl UdpPeerRecorder {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = match sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        };
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let peers = Arc::new(Mutex::new(Vec::new()));
        let peers_ref = Arc::clone(&peers);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop);
        let join = thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .name("mux-test-udp-recorder".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65_535];
                while !stop_ref.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            let data = buf[..n].to_vec();
                            peers_ref.lock().unwrap().push((peer, data.clone()));
                            let _ = sock.send_to(&data, peer);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        Self {
            target,
            peers,
            stop,
            join: Some(join),
        }
    }

    fn recorded(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.peers.lock().unwrap().clone()
    }
}

#[cfg(feature = "tun-tcp")]
impl Drop for UdpPeerRecorder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "tun-tcp")]
struct MultiPeerPacketHub {
    peers: Vec<(Ipv4Addr, MemoryPacketIo)>,
    next: usize,
}

#[cfg(feature = "tun-tcp")]
impl MultiPeerPacketHub {
    fn new(ips: &[Ipv4Addr]) -> (Self, Vec<MemoryPacketIo>) {
        let mut peers = Vec::with_capacity(ips.len());
        let mut clients = Vec::with_capacity(ips.len());
        for &ip in ips {
            let (dev, app) = MemoryPacketIo::pair(TUN_MTU, 64).unwrap();
            peers.push((ip, dev));
            clients.push(app);
        }
        (Self { peers, next: 0 }, clients)
    }
}

#[cfg(feature = "tun-tcp")]
impl PacketIo for MultiPeerPacketHub {
    fn mtu(&self) -> usize {
        TUN_MTU
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        for _ in 0..self.peers.len() {
            let idx = self.next;
            self.next = (self.next + 1) % self.peers.len();
            if let Some(pkt) = self.peers[idx].1.try_recv()? {
                return Ok(Some(pkt));
            }
        }
        Ok(None)
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        self.peers
            .iter_mut()
            .find(|(ip, _)| *ip == dst)
            .ok_or(io::ErrorKind::AddrNotAvailable)?
            .1
            .try_send(packet)
    }

    fn close(&mut self) {
        for (_, p) in &mut self.peers {
            p.close();
        }
    }
}

fn socks5_connect_stream(socks_port: u16, target_port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(6)))?;
    s.set_write_timeout(Some(Duration::from_secs(6)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth)?;
    if auth != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socks5 auth mismatch",
        ));
    }
    let port_be = target_port.to_be_bytes();
    s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(io::Error::other(format!("socks5 connect failed: {}", rep[1])));
    }
    Ok(s)
}

fn socks5_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> io::Result<()> {
    let mut s = socks5_connect_stream(socks_port, target_port)?;
    s.write_all(payload)?;
    s.flush()?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut got = Vec::new();
    s.read_to_end(&mut got)?;
    if got != payload {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("echo mismatch: got {} expected {}", got.len(), payload.len()),
        ));
    }
    Ok(())
}

fn read_socks5_reply(stream: &mut TcpStream) -> io::Result<(u8, SocketAddr)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad socks5 rep ver"));
    }
    let ip = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b)?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b)?;
            IpAddr::V6(std::net::Ipv6Addr::from(b))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut d = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut d)?;
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected socks5 atyp {other}"),
            ));
        }
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p)?;
    Ok((hdr[1], SocketAddr::new(ip, u16::from_be_bytes(p))))
}

fn send_socks5_bind_ip(
    socks_port: u16,
    expected_ip: Ipv4Addr,
    expected_port: u16,
) -> (TcpStream, u8, SocketAddr) {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth).unwrap();
    assert_eq!(auth, [0x05, 0x00]);
    let ip_b = expected_ip.octets();
    let p_b = expected_port.to_be_bytes();
    s.write_all(&[
        0x05, 0x02, 0x00, 0x01, ip_b[0], ip_b[1], ip_b[2], ip_b[3], p_b[0], p_b[1],
    ])
    .unwrap();
    s.flush().unwrap();
    let (rep, addr) = read_socks5_reply(&mut s).unwrap();
    (s, rep, addr)
}

fn send_socks5_bind_domain(
    socks_port: u16,
    domain: &str,
    expected_port: u16,
) -> (TcpStream, u8, SocketAddr) {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth).unwrap();
    assert_eq!(auth, [0x05, 0x00]);
    let db = domain.as_bytes();
    let mut req = Vec::with_capacity(7 + db.len());
    req.extend_from_slice(&[0x05, 0x02, 0x00, 0x03, u8::try_from(db.len()).unwrap()]);
    req.extend_from_slice(db);
    req.extend_from_slice(&expected_port.to_be_bytes());
    s.write_all(&req).unwrap();
    s.flush().unwrap();
    let (rep, addr) = read_socks5_reply(&mut s).unwrap();
    (s, rep, addr)
}

fn send_socks4_bind(
    socks_port: u16,
    ip: Ipv4Addr,
    expected_port: u16,
    socks4a_domain: Option<&str>,
) -> (TcpStream, u8, SocketAddr) {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
    let mut req = Vec::new();
    req.push(0x04);
    req.push(0x02);
    req.extend_from_slice(&expected_port.to_be_bytes());
    req.extend_from_slice(&ip.octets());
    req.push(0x00); // empty user id
    if let Some(domain) = socks4a_domain {
        req.extend_from_slice(domain.as_bytes());
        req.push(0x00);
    }
    s.write_all(&req).unwrap();
    s.flush().unwrap();
    let mut rep = [0u8; 8];
    s.read_exact(&mut rep).unwrap();
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
        u16::from_be_bytes([rep[2], rep[3]]),
    );
    (s, rep[1], addr)
}

#[cfg(feature = "tun-tcp")]
fn parse_uuid_bytes(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn server_with_mux_cfg(
    vless_port: u16,
    uuid: &str,
    require_padding: bool,
    udp_relay: bool,
) -> String {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-mux-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port, "networks": ["tcp"]},
            "multiplex": {
                "enabled": true,
                "requirePadding": require_padding
            },
            "settings": {
                "udpRelay": udp_relay,
                "users": [{"uuid": uuid, "name": "mux-user"}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string()
}

fn assert_clean_shutdown(inst: crate::CoreInstance, label: &str) {
    let report = inst.shutdown().unwrap();
    assert!(
        report.cleanup_failures().is_empty(),
        "{label} cleanup failures: {:?}",
        report.cleanup_failures()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end multiplex protocol matrix covering h2mux, smux, yamux, muxCool, and padding enforcement"
)]
fn multiplex_all_protocols_and_padding() {
    let echo = EchoTcpServer::start();
    let uuid = "a3482e88-686a-4a58-8126-99c9034e4b09";

    let protocols = [
        ("h2mux", Some(false), false),
        ("h2mux", Some(true), true),
        ("smux", Some(true), true),
        ("yamux", Some(true), true),
        ("muxCool", None, false),
    ];

    for (proto, padding, require_padding) in protocols {
        let server_port = free_v4_port();
        let fwd = CountingForwarder::start(server_port);
        let socks_port = free_v4_port();

        let server_cfg = server_with_mux_cfg(server_port, uuid, require_padding, false);
        let mut mpx = json!({
            "enabled": true,
            "protocol": proto,
            "maxStreamsPerConnection": 16
        });
        if proto != "muxCool" {
            mpx["maxConnections"] = json!(2);
            mpx["scaleUpStreams"] = json!(8);
        }
        if let Some(pad) = padding {
            mpx["padding"] = json!(pad);
        }

        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-mux-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": fwd.listen_port},
                "multiplex": mpx,
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "vless-mux-out"}
        })
        .to_string();

        let srv = start_native_core(&server_cfg, None);
        let cli = start_native_core(&client_cfg, None);

        // Open 4 concurrent streams to verify carrier sharing over 1 physical TCP connection.
        thread::scope(|scope| {
            let mut handles = Vec::new();
            for i in 0..4usize {
                handles.push(scope.spawn(move || {
                    let payload = format!("merged183-{proto}-{padding:?}-stream-{i}");
                    socks5_echo(socks_port, echo.port, payload.as_bytes()).unwrap();
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
        assert_eq!(
            fwd.accepted(),
            1,
            "expected 4 concurrent streams over {proto} (padding={padding:?}) to share 1 carrier, got {}",
            fwd.accepted()
        );

        assert_clean_shutdown(cli, "cli");
        assert_clean_shutdown(srv, "srv");
    }

    // Negative test: requirePadding=true rejects padding=false across sing-mux protocols.
    for proto in ["h2mux", "smux", "yamux"] {
        let server_port = free_v4_port();
        let socks_port = free_v4_port();
        let server_cfg = server_with_mux_cfg(server_port, uuid, true, false);
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-mux-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": server_port},
                "multiplex": {
                    "enabled": true,
                    "protocol": proto,
                    "padding": false,
                    "maxConnections": 1
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "vless-mux-out"}
        })
        .to_string();

        let srv = start_native_core(&server_cfg, None);
        let cli = start_native_core(&client_cfg, None);
        let res = socks5_echo(socks_port, echo.port, b"must-reject-unpadded");
        assert!(
            res.is_err(),
            "{proto} without padding must fail when server requires padding"
        );
        assert_clean_shutdown(cli, "cli");
        assert_clean_shutdown(srv, "srv");
    }
}

#[cfg(feature = "tun-tcp")]
async fn inject_udp_pkt(app: &mut MemoryPacketIo, dg: &UdpDatagram) {
    let pkt = encode_udp_packet(dg, TUN_MTU).unwrap();
    tokio::time::timeout(TEST_BOUND, async {
        loop {
            match app.try_send(&pkt) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(e) => panic!("udp packet inject: {e}"),
            }
        }
    })
    .await
    .unwrap();
}

#[cfg(feature = "tun-tcp")]
async fn recv_udp_pkt(app: &mut MemoryPacketIo) -> UdpDatagram {
    tokio::time::timeout(TEST_BOUND, async {
        loop {
            if let Some(pkt) = app.try_recv().unwrap() {
                return decode_udp_packet(&pkt, TUN_MTU).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap()
}

#[test]
fn multiplex_tcp_pool_watermarks() {
    let echo = EchoTcpServer::start();
    let uuid = "b4593f99-797b-4b69-9237-aac9145f5c1a";

    // Multiplex pool watermarks: scaleUpStreams=2, maxStreamsPerConnection=3, maxConnections=2
    {
        let server_port = free_v4_port();
        let fwd = CountingForwarder::start(server_port);
        let socks_port = free_v4_port();

        let server_cfg = server_with_mux_cfg(server_port, uuid, false, false);
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-mux-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": fwd.listen_port},
                "multiplex": {
                    "enabled": true,
                    "protocol": "h2mux",
                    "scaleUpStreams": 2,
                    "maxStreamsPerConnection": 3,
                    "maxConnections": 2
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "vless-mux-out"}
        })
        .to_string();

        let srv = start_native_core(&server_cfg, None);
        let cli = start_native_core(&client_cfg, None);

        let open_and_verify = |tag: &str| -> TcpStream {
            let mut s = socks5_connect_stream(socks_port, echo.port).unwrap();
            s.write_all(tag.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut buf = vec![0u8; tag.len()];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, tag.as_bytes());
            s
        };

        // Streams 1 and 2 stay on carrier #1 (1 < 2 then 2 triggers scale on stream #3).
        let s1 = open_and_verify("wm-stream-1");
        assert_eq!(fwd.accepted(), 1);
        let s2 = open_and_verify("wm-stream-2");
        assert_eq!(fwd.accepted(), 1);

        // Stream 3 exceeds scaleUpStreams=2 -> opens carrier #2.
        let s3 = open_and_verify("wm-stream-3");
        assert_eq!(fwd.accepted(), 2);

        // Streams 4, 5, 6 share the 2 carriers up to maxConnections*maxStreamsPerConnection = 6 without dialing #3.
        let s4 = open_and_verify("wm-stream-4");
        let s5 = open_and_verify("wm-stream-5");
        let s6 = open_and_verify("wm-stream-6");
        assert_eq!(fwd.accepted(), 2, "must cap at maxConnections=2");

        drop((s1, s2, s3, s4, s5, s6));
        assert_clean_shutdown(cli, "cli");
        assert_clean_shutdown(srv, "srv");
    }
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end UDP multiplexing, XUDP migration, and Vision+Mux integration test"
)]
fn multiplex_udp_xudp_and_vision() {
    let echo = EchoTcpServer::start();
    let uuid = "b4593f99-797b-4b69-9237-aac9145f5c1a";
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. UDP over multiplex: sing-mux (packetAddr) & muxCool (XUDP) + onlyTcp: true UDP bypass
    rt.block_on(async {
        let udp_echo = UdpPeerRecorder::start();

        // 1a. h2mux onlyTcp: false (sing-mux packetAddr)
        {
            let server_port = free_v4_port();
            let fwd = CountingForwarder::start(server_port);
            let srv = start_native_core(&server_with_mux_cfg(server_port, uuid, false, true), None);

            let client_plan = parse_native_config_json(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "tun-in",
                        "protocol": "tun",
                        "settings": {
                            "address": ["198.18.7.1/24"],
                            "mtu": 1500,
                            "stack": "weneed",
                            "icmp": {"forwarding": false}
                        }
                    }],
                    "outbound": [{
                        "tag": "vless-mux",
                        "protocol": "vless",
                        "server": {"address": "127.0.0.1", "port": fwd.listen_port},
                        "multiplex": {"enabled": true, "protocol": "h2mux", "onlyTcp": false, "maxConnections": 2},
                        "settings": {"uuid": uuid}
                    }],
                    "route": {"final": "vless-mux"}
                })
                .to_string(),
            )
            .unwrap();
            let (dev, mut app) = MemoryPacketIo::pair(TUN_MTU, 64).unwrap();
            let core = PreparedTunCore::prepare(
                &client_plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
                None,
            )
            .unwrap()
            .start(dev, TunTcpConfig::default())
            .await
            .unwrap();

            let src1 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 7, 1), 21001);
            let src2 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 7, 2), 21002);
            inject_udp_pkt(&mut app, &UdpDatagram { source: src1.into(), destination: udp_echo.target.into(), payload: b"sing-mux-udp-1".to_vec() }).await;
            inject_udp_pkt(&mut app, &UdpDatagram { source: src2.into(), destination: udp_echo.target.into(), payload: b"sing-mux-udp-2".to_vec() }).await;

            let mut replies = Vec::new();
            for _ in 0..2 {
                replies.push(recv_udp_pkt(&mut app).await);
            }
            assert!(replies.iter().any(|r| r.destination == std::net::SocketAddr::V4(src1) && r.payload == b"sing-mux-udp-1"));
            assert!(replies.iter().any(|r| r.destination == std::net::SocketAddr::V4(src2) && r.payload == b"sing-mux-udp-2"));
            assert_eq!(fwd.accepted(), 1, "h2mux packetAddr UDP shares 1 carrier");

            assert!(core.stop().await.unwrap().cleanup_clean);
            assert_clean_shutdown(srv, "srv");
        }

        // 1b. muxCool onlyTcp: false (XUDP) via PreparedTunCore + MemoryPacketIo
        {
            let server_port = free_v4_port();
            let fwd = CountingForwarder::start(server_port);
            let srv = start_native_core(&server_with_mux_cfg(server_port, uuid, false, true), None);

            let client_plan = parse_native_config_json(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "tun-in",
                        "protocol": "tun",
                        "settings": {
                            "address": ["198.18.7.1/24"],
                            "mtu": 1500,
                            "stack": "smoltcp",
                            "icmp": {"forwarding": false}
                        }
                    }],
                    "outbound": [{
                        "tag": "vless-mux",
                        "protocol": "vless",
                        "server": {"address": "127.0.0.1", "port": fwd.listen_port},
                        "multiplex": {"enabled": true, "protocol": "muxCool", "onlyTcp": false},
                        "settings": {"uuid": uuid}
                    }],
                    "route": {"final": "vless-mux"}
                })
                .to_string(),
            )
            .unwrap();
            let (dev, mut app) = MemoryPacketIo::pair(TUN_MTU, 64).unwrap();
            let core = PreparedTunCore::prepare(
                &client_plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
                None,
            )
            .unwrap()
            .start(dev, TunTcpConfig::default())
            .await
            .unwrap();

            let src = SocketAddrV4::new(Ipv4Addr::new(198, 18, 7, 3), 21003);
            inject_udp_pkt(&mut app, &UdpDatagram { source: src.into(), destination: udp_echo.target.into(), payload: b"muxcool-xudp-pkt".to_vec() }).await;
            let reply = recv_udp_pkt(&mut app).await;
            assert_eq!(reply.destination, std::net::SocketAddr::V4(src));
            assert_eq!(reply.payload, b"muxcool-xudp-pkt");
            assert_eq!(fwd.accepted(), 1);

            assert!(core.stop().await.unwrap().cleanup_clean);
            assert_clean_shutdown(srv, "srv");
        }

        // 1c. yamux onlyTcp: true (TCP uses mux carrier #1; UDP bypasses mux -> direct VLESS UDP carrier #2)
        {
            let server_port = free_v4_port();
            let fwd = CountingForwarder::start(server_port);
            let srv = start_native_core(&server_with_mux_cfg(server_port, uuid, false, true), None);

            let client_plan = parse_native_config_json(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "tun-in",
                        "protocol": "tun",
                        "settings": {
                            "address": ["198.18.7.1/24"],
                            "mtu": 1500,
                            "stack": "weneed",
                            "icmp": {"forwarding": false}
                        }
                    }],
                    "outbound": [{
                        "tag": "vless-mux",
                        "protocol": "vless",
                        "server": {"address": "127.0.0.1", "port": fwd.listen_port},
                        "multiplex": {"enabled": true, "protocol": "yamux", "onlyTcp": true, "scaleUpStreams": 8, "maxConnections": 2},
                        "settings": {"uuid": uuid}
                    }],
                    "route": {"final": "vless-mux"}
                })
                .to_string(),
            )
            .unwrap();
            let tcp_ip = Ipv4Addr::new(198, 18, 7, 10);
            let udp_ip = Ipv4Addr::new(198, 18, 7, 11);
            let (hub, mut apps) = MultiPeerPacketHub::new(&[tcp_ip, udp_ip]);
            let mut udp_app = apps.pop().unwrap();
            let tcp_app = apps.pop().unwrap();
            let core = PreparedTunCore::prepare(
                &client_plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
                None,
            )
            .unwrap()
            .start(hub, TunTcpConfig::default())
            .await
            .unwrap();

            let (tcp_owner, mut stream, _) = spawn_client(
                tcp_app,
                TunTcpConfig::default(),
                SocketAddrV4::new(tcp_ip, 22001),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo.port),
            )
            .unwrap();
            stream.write_all(b"only-tcp-mux-ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut tbuf = [0u8; 17];
            stream.read_exact(&mut tbuf).await.unwrap();
            assert_eq!(&tbuf, b"only-tcp-mux-ping");
            assert_eq!(fwd.accepted(), 1);

            let udp_src = SocketAddrV4::new(udp_ip, 22002);
            inject_udp_pkt(&mut udp_app, &UdpDatagram { source: udp_src.into(), destination: udp_echo.target.into(), payload: b"only-tcp-udp-bypass".to_vec() }).await;
            let udp_rep = recv_udp_pkt(&mut udp_app).await;
            assert_eq!(udp_rep.payload, b"only-tcp-udp-bypass");
            assert_eq!(
                fwd.accepted(),
                2,
                "onlyTcp=true must bypass mux carrier #1 and open a separate direct VLESS UDP connection"
            );

            drop(stream);
            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean, "{report:#?}");
            tcp_owner.stop().await.unwrap();
            assert_clean_shutdown(srv, "srv");
        }

        // 2. Cross-carrier muxCool XUDP GlobalID migration preserves inbound UDP NAT peer SocketAddr
        {
            let server_port = free_v4_port();
            let srv = start_native_core(&server_with_mux_cfg(server_port, uuid, false, true), None);
            let gid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            let acct = Arc::new(weneed_vless_session::Account::new(
                parse_uuid_bytes(uuid),
                String::new(),
                0,
                String::new(),
            ));
            let target = MuxTarget {
                net: MuxNet::Udp,
                port: udp_echo.target.port(),
                addr: MuxAddr::Ipv4(Ipv4Addr::LOCALHOST.octets()),
            };

            let before_count = udp_echo.recorded().len();

            // Carrier #1 sends UDP payload with explicit GlobalID, then disconnects.
            {
                let mut req_bytes = Vec::new();
                OutboundSession::new(
                    Arc::clone(&acct),
                    RequestMetadata::new(Command::Mux, None, HeaderAddons::default()),
                )
                .send_request(&mut req_bytes)
                .unwrap();
                let f1 = encode_forward_mux_frame(
                    &MuxFrame {
                        session_id: 1,
                        status: MuxStatus::New,
                        opt: MUX_OPT_DATA,
                        target: Some(target.clone()),
                        endpoints: None,
                        payload: Some(b"xudp-mig-1".to_vec()),
                    },
                    Some(gid),
                )
                .unwrap();
                let mut stream = TokioTcpStream::connect((Ipv4Addr::LOCALHOST, server_port)).await.unwrap();
                stream.write_all(&req_bytes).await.unwrap();
                stream.write_all(&f1).await.unwrap();
                stream.flush().await.unwrap();
                let mut vless_resp = [0u8; 2];
                stream.read_exact(&mut vless_resp).await.unwrap();
                assert_eq!(vless_resp, [0x00, 0x00]);
                let (rep, _) = read_forward_mux_frame(&mut stream).await.unwrap();
                assert_eq!(rep.payload.as_deref(), Some(b"xudp-mig-1".as_slice()));
            }

            // Carrier #2 connects freshly with the same GlobalID and reuses the migrated NAT socket.
            {
                let mut req_bytes = Vec::new();
                OutboundSession::new(
                    Arc::clone(&acct),
                    RequestMetadata::new(Command::Mux, None, HeaderAddons::default()),
                )
                .send_request(&mut req_bytes)
                .unwrap();
                let f2 = encode_forward_mux_frame(
                    &MuxFrame {
                        session_id: 7,
                        status: MuxStatus::New,
                        opt: MUX_OPT_DATA,
                        target: Some(target),
                        endpoints: None,
                        payload: Some(b"xudp-mig-2".to_vec()),
                    },
                    Some(gid),
                )
                .unwrap();
                let mut stream = TokioTcpStream::connect((Ipv4Addr::LOCALHOST, server_port)).await.unwrap();
                stream.write_all(&req_bytes).await.unwrap();
                stream.write_all(&f2).await.unwrap();
                stream.flush().await.unwrap();
                let mut vless_resp = [0u8; 2];
                stream.read_exact(&mut vless_resp).await.unwrap();
                assert_eq!(vless_resp, [0x00, 0x00]);
                let (rep, _) = read_forward_mux_frame(&mut stream).await.unwrap();
                assert_eq!(rep.payload.as_deref(), Some(b"xudp-mig-2".as_slice()));
            }

            let recs = udp_echo.recorded();
            assert_eq!(recs.len(), before_count + 2);
            assert_eq!(
                recs[before_count].0, recs[before_count + 1].0,
                "XUDP GlobalID migration must preserve outbound UDP NAT socket"
            );

            assert_clean_shutdown(srv, "srv");
        }

        // 3. Vision + Command::Mux allows XUDP and closes the carrier on a TCP sub-stream
        {
            let cert =
                rcgen::generate_simple_self_signed(vec!["vision-mux.test".to_owned()]).unwrap();
            let cert_pem = pem_encode("CERTIFICATE", cert.cert.der());
            let key_pem = pem_encode("PRIVATE KEY", &cert.signing_key.serialize_der());
            let server_port = free_v4_port();
            let vision_uuid = "c56940aa-8a8c-4c7a-a348-bbd025606d2b";
            let server_cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vless-vision-mux-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": server_port, "networks": ["tcp"]},
                    "multiplex": {"enabled": true},
                    "settings": {
                        "udpRelay": true,
                        "users": [{"uuid": vision_uuid, "name": "vis-mux", "flow": "vision"}]
                    },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "certificates": [{"cert": cert_pem, "key": key_pem}]
                        }
                    }
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string();

            let srv = start_native_core(&server_cfg, None);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let tls_cfg = Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let sni = rustls::pki_types::ServerName::try_from("vision-mux.test").unwrap();
            let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, server_port)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let conn = rustls::ClientConnection::new(tls_cfg, sni).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);

            let vision_id_bytes = parse_uuid_bytes(vision_uuid);
            let acct = Arc::new(weneed_vless_session::Account::new(
                vision_id_bytes,
                "xtls-rprx-vision".to_owned(),
                0,
                String::new(),
            ));
            OutboundSession::new(
                acct,
                RequestMetadata::new(
                    Command::Mux,
                    None,
                    HeaderAddons {
                        flow: "xtls-rprx-vision".to_owned(),
                        seed: Vec::new(),
                    },
                ),
            )
            .send_request(&mut tls)
            .unwrap();

            // Send Vision-wrapped Mux frame: session 1 = XUDP UDP (allowed)
            let udp_frame = encode_forward_mux_frame(
                &MuxFrame {
                    session_id: 1,
                    status: MuxStatus::New,
                    opt: MUX_OPT_DATA,
                    target: Some(MuxTarget {
                        net: MuxNet::Udp,
                        port: udp_echo.target.port(),
                        addr: MuxAddr::Ipv4(Ipv4Addr::LOCALHOST.octets()),
                    }),
                    endpoints: None,
                    payload: Some(b"vision-xudp-ok".to_vec()),
                },
                Some([9, 8, 7, 6, 5, 4, 3, 2]),
            )
            .unwrap();
            let tcp_frame = encode_forward_mux_frame(
                &MuxFrame {
                    session_id: 2,
                    status: MuxStatus::New,
                    opt: 0,
                    target: Some(MuxTarget {
                        net: MuxNet::Tcp,
                        port: echo.port,
                        addr: MuxAddr::Ipv4(Ipv4Addr::LOCALHOST.octets()),
                    }),
                    endpoints: None,
                    payload: Some(b"vision-tcp-must-fail".to_vec()),
                },
                None,
            )
            .unwrap();

            let mut encoder = FrameEncoder::new(vision_id_bytes);
            let p1 = encoder.prepare(&udp_frame, 0, VisionCommand::Continue).unwrap();
            tls.write_all(p1.bytes()).unwrap();
            tls.flush().unwrap();
            encoder.complete_write(p1.operation()).unwrap();

            let mut vless_resp = [0u8; 2];
            tls.read_exact(&mut vless_resp).unwrap();
            assert_eq!(vless_resp, [0x00, 0x00]);

            let mut decoder = VisionFrameDecoder::new(vision_id_bytes);
            let mut decoded_mux = Vec::new();
            let mut got_udp = false;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && !got_udp {
                let mut wire_buf = [0u8; 4096];
                let n = tls.read(&mut wire_buf).unwrap();
                assert!(n > 0, "unexpected EOF waiting for Vision mux UDP response");
                let out = decoder.push(&wire_buf[..n]).unwrap();
                decoded_mux.extend_from_slice(&out.content);
                loop {
                    let mut cur = std::io::Cursor::new(decoded_mux.as_slice());
                    if let Ok((f, _)) = read_forward_mux_frame(&mut cur).await {
                        let consumed = usize::try_from(cur.position()).unwrap();
                        decoded_mux.drain(..consumed);
                        if f.session_id == 1 && f.payload.as_deref() == Some(b"vision-xudp-ok".as_slice()) {
                            got_udp = true;
                        }
                    } else {
                        break;
                    }
                }
            }
            assert!(got_udp, "Vision + Command::Mux must allow UDP XUDP sub-stream");

            // Per A-24 (spec L835/L846): Vision + Command::Mux receiving a TCP sub-stream
            // must immediately disconnect the carrier connection (not keep it alive).
            let p2 = encoder.prepare(&tcp_frame, 0, VisionCommand::Continue).unwrap();
            let write_disconnected = match tls.write_all(p2.bytes()).and_then(|()| tls.flush()) {
                Ok(()) => {
                    encoder.complete_write(p2.operation()).unwrap();
                    false
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    true
                }
                Err(e) => panic!("unexpected write error sending Vision mux TCP frame: {e}"),
            };
            let mut carrier_closed = write_disconnected;
            let close_deadline = Instant::now() + Duration::from_secs(5);
            while !carrier_closed && Instant::now() < close_deadline {
                let mut wire_buf = [0u8; 4096];
                match tls.read(&mut wire_buf) {
                    Ok(0) => carrier_closed = true,
                    Ok(n) => {
                        let out = decoder.push(&wire_buf[..n]).unwrap();
                        decoded_mux.extend_from_slice(&out.content);
                        loop {
                            let mut cur = std::io::Cursor::new(decoded_mux.as_slice());
                            if let Ok((f, _)) = read_forward_mux_frame(&mut cur).await {
                                let consumed = usize::try_from(cur.position()).unwrap();
                                decoded_mux.drain(..consumed);
                                assert_ne!(
                                    f.session_id, 2,
                                    "Vision + Command::Mux must abort carrier instead of serving TCP sub-stream"
                                );
                            } else {
                                break;
                            }
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        carrier_closed = true;
                    }
                    Err(e) => panic!("unexpected read error waiting for Vision mux carrier close: {e}"),
                }
            }
            assert!(
                carrier_closed,
                "Vision + Command::Mux must immediately disconnect carrier upon receiving TCP sub-stream"
            );

            drop(tls);
            assert_clean_shutdown(srv, "srv");
        }
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end SOCKS4/4a/5 and mixed BIND matrix test"
)]
fn socks_and_mixed_bind() {
    let reserve_port = |_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let inbounds: [TcpListener; 6] = std::array::from_fn(reserve_port);
    let bind_range: [TcpListener; 2] = std::array::from_fn(reserve_port);
    let [p_socks, p_socks_nonloop, p_socks_range, p_socks_any, p_socks_disabled, p_mixed] =
        inbounds.each_ref().map(|listener| listener.local_addr().unwrap().port());
    let [range_port_a, range_port_b] =
        bind_range.each_ref().map(|listener| listener.local_addr().unwrap().port());

    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "bindWaitTimeoutSecs": 1
            }
        },
        "dns": {
            "resolvers": [
                {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/24", "ttlSecs": 60}},
                {"tag": "hosts-real", "type": "hosts", "settings": {"entries": {
                    "bindpeer.test": ["127.0.0.1"],
                    "wrongpeer.test": ["127.0.0.2"]
                }}}
            ],
            "rules": [
                {"when": {"domainSuffix": ["test"]}, "action": {"type": "route", "resolver": "fake"}}
            ],
            "final": "hosts-real"
        },
        "inbound": [
            {
                "tag": "socks-bind",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks},
                "settings": {"versions": ["5"], "udpRelay": false, "bind": {"enabled": true}}
            },
            {
                "tag": "socks-nonloop",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_nonloop},
                "settings": {"versions": ["5"], "udpRelay": false, "bind": {"enabled": true, "listenAddress": "192.0.2.1"}}
            },
            {
                "tag": "socks-range",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_range},
                "settings": {"versions": ["5"], "udpRelay": false, "bind": {"enabled": true, "port": format!("{range_port_a},{range_port_b}")}}
            },
            {
                "tag": "socks-any",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_any},
                "settings": {"versions": ["5"], "udpRelay": false, "bind": {"enabled": true, "allowAnyPeer": true}}
            },
            {
                "tag": "socks-disabled",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_disabled},
                "settings": {"versions": ["5"], "udpRelay": false, "bind": {"enabled": false}}
            },
            {
                "tag": "mixed-bind",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": p_mixed},
                "settings": {"udpRelay": false, "bind": {"enabled": true}}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();

    drop(inbounds);
    let inst = start_native_core(&cfg, None);

    // 1. SOCKS5 BIND happy path + DST.PORT mismatch ignored + Reply #1/#2 + bidirectional relay
    {
        let (mut ctrl, rep1, bound) = send_socks5_bind_ip(p_socks, Ipv4Addr::LOCALHOST, 54321);
        assert_eq!(rep1, 0x00);
        assert_ne!(bound.port(), 0);
        let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, bound.port())).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
        let (rep2, peer_reported) = read_socks5_reply(&mut ctrl).unwrap();
        assert_eq!(rep2, 0x00);
        assert_eq!(peer_reported.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(peer_reported.port(), 54321);

        peer.write_all(b"peer->client").unwrap();
        peer.flush().unwrap();
        let mut cbuf = [0u8; 12];
        ctrl.read_exact(&mut cbuf).unwrap();
        assert_eq!(&cbuf, b"peer->client");

        ctrl.write_all(b"client->peer").unwrap();
        ctrl.flush().unwrap();
        let mut pbuf = [0u8; 12];
        peer.read_exact(&mut pbuf).unwrap();
        assert_eq!(&pbuf, b"client->peer");
    }

    // 2. Loopback 0.0.0.0:0 allowed without allowAnyPeer; non-loopback 0.0.0.0:0 without allowAnyPeer rejected (REP=0x02), with allowAnyPeer succeeds
    {
        let (mut ctrl_lb, initial_rep_lb, bound_lb) =
            send_socks5_bind_ip(p_socks, Ipv4Addr::UNSPECIFIED, 0);
        assert_eq!(initial_rep_lb, 0x00, "loopback 0.0.0.0:0 without allowAnyPeer must succeed");
        let mut peer_lb = TcpStream::connect((Ipv4Addr::LOCALHOST, bound_lb.port())).unwrap();
        let (peer_rep_lb, _) = read_socks5_reply(&mut ctrl_lb).unwrap();
        assert_eq!(peer_rep_lb, 0x00);
        peer_lb.write_all(b"lb-any").unwrap();
        let mut buf_lb = [0u8; 6];
        ctrl_lb.read_exact(&mut buf_lb).unwrap();
        assert_eq!(&buf_lb, b"lb-any");

        let (_ctrl, rep_deny, _) = send_socks5_bind_ip(p_socks_nonloop, Ipv4Addr::UNSPECIFIED, 0);
        assert_eq!(rep_deny, 0x02, "non-loopback 0.0.0.0:0 without allowAnyPeer must return REP=0x02");

        let (mut ctrl, rep1, bound) = send_socks5_bind_ip(p_socks_any, Ipv4Addr::UNSPECIFIED, 0);
        assert_eq!(rep1, 0x00);
        let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, bound.port())).unwrap();
        let (rep2, _) = read_socks5_reply(&mut ctrl).unwrap();
        assert_eq!(rep2, 0x00);
        peer.write_all(b"any-peer").unwrap();
        let mut buf = [0u8; 8];
        ctrl.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"any-peer");
    }

    // 3. Explicit bind port range enforcement
    {
        drop(bind_range);
        let (ctrl, rep1, bound) = send_socks5_bind_ip(p_socks_range, Ipv4Addr::LOCALHOST, 0);
        assert_eq!(rep1, 0x00);
        assert!(
            BTreeSet::from([range_port_a, range_port_b]).contains(&bound.port()),
            "bound port {} outside configured portRanges",
            bound.port()
        );
        drop(ctrl);
    }

    // 4. Domain DST.ADDR skipping fakeIp resolves to 127.0.0.1 and completes BIND
    {
        let (mut ctrl, rep1, bound) = send_socks5_bind_domain(p_socks, "bindpeer.test", 0);
        assert_eq!(rep1, 0x00);
        let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, bound.port())).unwrap();
        let (rep2, _) = read_socks5_reply(&mut ctrl).unwrap();
        assert_eq!(rep2, 0x00);
        peer.write_all(b"domain-bind-ok").unwrap();
        let mut buf = [0u8; 14];
        ctrl.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"domain-bind-ok");
    }

    // 5. Wrong-IP peer is closed immediately and does not reset the 1s bindWaitTimeoutSecs deadline
    {
        let start = Instant::now();
        let (mut ctrl, rep1, bound) = send_socks5_bind_domain(p_socks, "wrongpeer.test", 0);
        assert_eq!(rep1, 0x00);
        thread::sleep(Duration::from_millis(350));
        let mut wrong_peer = TcpStream::connect((Ipv4Addr::LOCALHOST, bound.port())).unwrap();
        wrong_peer
            .set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        let mut discard = [0u8; 16];
        let closed = wrong_peer.read(&mut discard).unwrap();
        assert_eq!(closed, 0, "wrong-IP peer must be closed immediately");

        let reply2 = read_socks5_reply(&mut ctrl);
        let elapsed = start.elapsed();
        if let Ok((code, _)) = reply2 {
            assert_ne!(code, 0x00, "wrong-IP peer must not earn Reply #2");
        }
        assert!(
            elapsed < Duration::from_secs(3),
            "single monotonic wait timeout exceeded despite wrong peer attempt: {elapsed:?}"
        );
    }

    // 6. Control EOF immediately closes bound listener port
    {
        let (ctrl, rep1, bound) = send_socks5_bind_ip(p_socks, Ipv4Addr::LOCALHOST, 0);
        assert_eq!(rep1, 0x00);
        drop(ctrl);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut refused = false;
        while Instant::now() < deadline {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, bound.port())).is_err() {
                refused = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(refused, "control EOF must close BIND listener immediately");
    }

    // 7. Disabled settings.bind -> REP=0x07
    {
        let (_ctrl, rep, _) = send_socks5_bind_ip(p_socks_disabled, Ipv4Addr::LOCALHOST, 0);
        assert_eq!(rep, 0x07);
    }

    // 8. Mixed inbound supports SOCKS5, SOCKS4, and SOCKS4a BIND (with domain FakeIP bypass)
    {
        let (mut ctrl5, rep5_1, b5) = send_socks5_bind_ip(p_mixed, Ipv4Addr::LOCALHOST, 0);
        assert_eq!(rep5_1, 0x00);
        let mut peer5 = TcpStream::connect((Ipv4Addr::LOCALHOST, b5.port())).unwrap();
        let (rep5_2, _) = read_socks5_reply(&mut ctrl5).unwrap();
        assert_eq!(rep5_2, 0x00);
        peer5.write_all(b"mixed-v5").unwrap();
        let mut buf5 = [0u8; 8];
        ctrl5.read_exact(&mut buf5).unwrap();
        assert_eq!(&buf5, b"mixed-v5");

        let (mut ctrl4, rep4_1, b4) = send_socks4_bind(p_mixed, Ipv4Addr::LOCALHOST, 0, None);
        assert_eq!(rep4_1, 0x5A);
        let mut peer4 = TcpStream::connect((Ipv4Addr::LOCALHOST, b4.port())).unwrap();
        let mut rep4_2 = [0u8; 8];
        ctrl4.read_exact(&mut rep4_2).unwrap();
        assert_eq!(rep4_2[1], 0x5A);
        peer4.write_all(b"mixed-v4").unwrap();
        let mut buf4 = [0u8; 8];
        ctrl4.read_exact(&mut buf4).unwrap();
        assert_eq!(&buf4, b"mixed-v4");

        let (mut socks4a_ctrl, socks4a_bind_rep, socks4a_bound) =
            send_socks4_bind(p_mixed, Ipv4Addr::new(0, 0, 0, 1), 0, Some("bindpeer.test"));
        assert_eq!(socks4a_bind_rep, 0x5A);
        let mut socks4a_peer = TcpStream::connect((Ipv4Addr::LOCALHOST, socks4a_bound.port())).unwrap();
        let mut socks4a_peer_rep = [0u8; 8];
        socks4a_ctrl.read_exact(&mut socks4a_peer_rep).unwrap();
        assert_eq!(socks4a_peer_rep[1], 0x5A);
        socks4a_peer.write_all(b"mixed-4a").unwrap();
        let mut socks4a_buf = [0u8; 8];
        socks4a_ctrl.read_exact(&mut socks4a_buf).unwrap();
        assert_eq!(&socks4a_buf, b"mixed-4a");
    }

    assert_clean_shutdown(inst, "inst");
}
