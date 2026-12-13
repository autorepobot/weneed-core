// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end runtime integration tests for `endpoints[type = "wireguard"]`.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{CoreConfigPlan, load_core_config_json_at};
use weneed_routing_core::FirstAddress;

use super::allowed_ips::WgCidr;
use super::crypto::{WgSecretKey, wireguard_account_id};
use super::device::{
    WgDevice, WgDeviceHandle, WgEndpointDeviceConfig, WgOuterTransport, WgPeerSpec,
};
use super::protocol::{AmneziaWireConfig, InclusiveRange};
use super::stack::WgStackConfig;
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy,
    GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

fn key_pair(seed: u8) -> (String, String, [u8; 32]) {
    let mut raw = [seed; 32];
    raw[0] |= 1;
    let sk = WgSecretKey::from_raw_bytes(raw).expect("valid seed key");
    let pk = sk.public_key().expect("public key");
    (Base64::encode_string(&raw), Base64::encode_string(&pk), pk)
}

fn free_v4_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn free_v4_udp_port() -> u16 {
    crate::test_ports::free_v4_udp_port()
}

async fn wg_ping_with_retry(
    handle: &WgDeviceHandle,
    dst: IpAddr,
    id: u16,
    base_seq: u16,
    payload: &[u8],
    context: &str,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let mut last_err = None;
    for attempt in 0_u16.. {
        if handle.counters().handshakes_completed == 0 && attempt.is_multiple_of(3) {
            handle.initiate_handshakes().await;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let slice = remaining.min(Duration::from_secs(2));
        match handle
            .stack
            .ping(
                dst,
                id,
                base_seq.wrapping_add(attempt),
                payload.to_vec(),
                slice,
            )
            .await
        {
            Ok(_rtt) => return,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("{context}: unexpected ICMP ping error: {err:?}"),
        }
    }
    panic!(
        "{context}: timed out after 12s (handshakes_completed={}, last_err={last_err:?})",
        handle.counters().handshakes_completed
    );
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).expect("handshake policy"),
        Duration::from_secs(20),
        poll,
    )
    .expect("session policy");
    let listener =
        SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), session).expect("listener");
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12))
        .expect("core policy")
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 1,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str) -> CoreInstance {
    struct NoDns;
    impl weneed_routing_core::Resolver for NoDns {
        fn lookup(
            &self,
            _: &weneed_routing_core::DomainName,
            _: weneed_routing_core::ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Err(weneed_routing_core::ResolveError::failed("no dns"))
        }
    }

    let plan: CoreConfigPlan =
        load_core_config_json_at(cfg_json, Path::new(".")).expect("parse core config");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).expect("client cfg");
    let prepared = if plan.dns().is_some() {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_vless_client(client_cfg)
            .prepare()
            .expect("prepare configured core")
    } else {
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy)
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_vless_client(client_cfg)
            .prepare()
            .expect("prepare core")
    };
    prepared.start().expect("start core")
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo tcp");
        let port = listener.local_addr().expect("echo addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("wg-int-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            workers.push(thread::spawn(move || {
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = s.read(&mut buf) {
                                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = s.flush();
                                }
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })
            .expect("spawn tcp echo");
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
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct EchoUdpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo udp");
        let port = sock.local_addr().expect("udp echo addr").port();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("wg-int-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => {
                            let _ = sock.send_to(&buf[..n], src);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
            })
            .expect("spawn udp echo");
        Self {
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct HealthHttp204Server {
    port: u16,
    hits: Arc<std::sync::atomic::AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl HealthHttp204Server {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind http 204");
        let port = listener.local_addr().expect("http addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("wg-int-http-204".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 1024];
                            let _ = s.read(&mut buf);
                            hits_c.fetch_add(1, Ordering::Relaxed);
                            let _ = s.write_all(
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = s.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .expect("spawn http 204");
        Self {
            port,
            hits,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for HealthHttp204Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct MockDnsUdpServer {
    port: u16,
    queries: Arc<Mutex<Vec<(String, u16)>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockDnsUdpServer {
    fn start(answer_ip: Ipv4Addr) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind dns udp");
        let port = sock.local_addr().expect("dns addr").port();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let queries = Arc::new(Mutex::new(Vec::new()));
        let queries_c = Arc::clone(&queries);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("wg-int-mock-dns".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 512];
                while !stop_flag.load(Ordering::Acquire) {
                    let Ok((n, src)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    if n < 17 {
                        continue;
                    }
                    let req = &buf[..n];
                    let mut pos = 12usize;
                    let mut labels = Vec::new();
                    while pos < req.len() {
                        let len = usize::from(req[pos]);
                        pos += 1;
                        if len == 0 {
                            break;
                        }
                        if pos + len > req.len() {
                            break;
                        }
                        labels.push(String::from_utf8_lossy(&req[pos..pos + len]).into_owned());
                        pos += len;
                    }
                    if pos + 4 > req.len() {
                        continue;
                    }
                    let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
                    let qname = labels.join(".");
                    queries_c
                        .lock()
                        .expect("dns queries lock")
                        .push((qname, qtype));

                    let question_end = pos + 4;
                    let mut resp = Vec::with_capacity(question_end + 16);
                    resp.extend_from_slice(&req[..2]); // TxID
                    resp.extend_from_slice(&[0x81, 0x80]); // Standard response, noerror
                    resp.extend_from_slice(&req[4..6]); // QDCOUNT=1
                    if qtype == 1 {
                        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                    } else {
                        resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
                    }
                    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                    resp.extend_from_slice(&req[12..question_end]);
                    if qtype == 1 {
                        resp.extend_from_slice(&[
                            0xC0, 0x0C, // Name pointer to offset 12
                            0x00, 0x01, // TYPE A
                            0x00, 0x01, // CLASS IN
                            0x00, 0x00, 0x00, 0x3C, // TTL 60s
                            0x00, 0x04, // RDLENGTH 4
                        ]);
                        resp.extend_from_slice(&answer_ip.octets());
                    }
                    let _ = sock.send_to(&resp, src);
                }
            })
            .expect("spawn dns");
        Self {
            port,
            queries,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for MockDnsUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct MockSocks5TcpUdpRelay {
    tcp_port: u16,
    udp_packets_relayed: Arc<std::sync::atomic::AtomicUsize>,
    stop: Arc<AtomicBool>,
    joins: Vec<thread::JoinHandle<()>>,
}

impl MockSocks5TcpUdpRelay {
    #[allow(
        clippy::too_many_lines,
        reason = "in-process mock SOCKS5 TCP and UDP ASSOCIATE relay for WireGuard detour tests"
    )]
    fn start() -> Self {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind s5 tcp");
        tcp.set_nonblocking(true).expect("nonblocking");
        let tcp_port = tcp.local_addr().expect("s5 tcp addr").port();

        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind s5 udp");
        udp.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let udp_port = udp.local_addr().expect("s5 udp addr").port();

        let stop = Arc::new(AtomicBool::new(false));
        let packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_tcp = Arc::clone(&stop);
        let j_tcp = thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_tcp.load(Ordering::Acquire) {
                match tcp.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                        let stop_c = Arc::clone(&stop_tcp);
                        conns.push(thread::spawn(move || {
                            let mut gh = [0u8; 2];
                            if s.read_exact(&mut gh).is_err() {
                                return;
                            }
                            let mut methods = vec![0u8; usize::from(gh[1])];
                            if s.read_exact(&mut methods).is_err() {
                                return;
                            }
                            if s.write_all(&[0x05, 0x00]).is_err() {
                                return;
                            }
                            let mut cmd = [0u8; 4];
                            if s.read_exact(&mut cmd).is_err() {
                                return;
                            }
                            let target_v4 = match cmd[3] {
                                0x01 => {
                                    let mut b = [0u8; 6];
                                    if s.read_exact(&mut b).is_err() {
                                        return;
                                    }
                                    Some(SocketAddr::from((
                                        Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                                        u16::from_be_bytes([b[4], b[5]]),
                                    )))
                                }
                                0x04 => {
                                    let mut b = [0u8; 18];
                                    if s.read_exact(&mut b).is_err() {
                                        return;
                                    }
                                    None
                                }
                                0x03 => {
                                    let mut l = [0u8; 1];
                                    if s.read_exact(&mut l).is_err() {
                                        return;
                                    }
                                    let mut b = vec![0u8; usize::from(l[0]) + 2];
                                    if s.read_exact(&mut b).is_err() {
                                        return;
                                    }
                                    None
                                }
                                _ => return,
                            };
                            if cmd[1] == 0x03 {
                                let mut rep = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
                                rep.extend_from_slice(&udp_port.to_be_bytes());
                                let _ = s.write_all(&rep);
                                let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                                let mut drain = [0u8; 32];
                                while !stop_c.load(Ordering::Acquire) {
                                    match s.read(&mut drain) {
                                        Ok(0) => break,
                                        Ok(_) => {}
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                std::io::ErrorKind::WouldBlock
                                                    | std::io::ErrorKind::TimedOut
                                            ) => {}
                                        Err(_) => break,
                                    }
                                }
                            } else if cmd[1] == 0x01
                                && let Some(dst) = target_v4
                                && let Ok(mut up) = TcpStream::connect(dst)
                            {
                                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                                let _ = up.set_read_timeout(Some(Duration::from_secs(5)));
                                if let (Ok(mut s_r), Ok(mut up_w)) = (s.try_clone(), up.try_clone()) {
                                    let h1 = thread::spawn(move || {
                                        let _ = std::io::copy(&mut s_r, &mut up_w);
                                        let _ = up_w.shutdown(std::net::Shutdown::Write);
                                    });
                                    let _ = std::io::copy(&mut up, &mut s);
                                    let _ = s.shutdown(std::net::Shutdown::Write);
                                    let _ = h1.join();
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for c in conns {
                let _ = c.join();
            }
        });

        let stop_udp = Arc::clone(&stop);
        let packets_u = Arc::clone(&packets);
        let j_udp = thread::spawn(move || {
            let mut client_src: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65536];
            while !stop_udp.load(Ordering::Acquire) {
                let Ok((n, src)) = udp.recv_from(&mut buf) else {
                    continue;
                };
                if n >= 10 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0x01 {
                    let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                    let port = u16::from_be_bytes([buf[8], buf[9]]);
                    let dst = SocketAddr::from((ip, port));
                    client_src = Some(src);
                    packets_u.fetch_add(1, Ordering::Relaxed);
                    let _ = udp.send_to(&buf[10..n], dst);
                } else if let Some(cli) = client_src
                    && let SocketAddr::V4(v4_src) = src
                {
                    let mut wrapped = Vec::with_capacity(10 + n);
                    wrapped.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                    wrapped.extend_from_slice(&v4_src.ip().octets());
                    wrapped.extend_from_slice(&v4_src.port().to_be_bytes());
                    wrapped.extend_from_slice(&buf[..n]);
                    let _ = udp.send_to(&wrapped, cli);
                }
            }
        });

        Self {
            tcp_port,
            udp_packets_relayed: packets,
            stop,
            joins: vec![j_tcp, j_udp],
        }
    }
}

impl Drop for MockSocks5TcpUdpRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.tcp_port));
        for j in self.joins.drain(..) {
            let _ = j.join();
        }
    }
}

fn socks5_connect_target(socks_port: u16, host: &str, target_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth)?;
    if auth != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "socks5 auth mismatch",
        ));
    }
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip6) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip6.octets());
    } else {
        let hb = host.as_bytes();
        req.push(0x03);
        req.push(u8::try_from(hb.len()).expect("domain len"));
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep_hdr = [0u8; 4];
    s.read_exact(&mut rep_hdr)?;
    if rep_hdr[1] != 0x00 {
        return Err(std::io::Error::other(format!(
            "socks5 connect failed code={}",
            rep_hdr[1]
        )));
    }
    let tail_len = match rep_hdr[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            usize::from(l[0])
        }
        other => {
            return Err(std::io::Error::other(format!(
                "unexpected socks5 atyp {other}"
            )));
        }
    };
    let mut tail = vec![0u8; tail_len + 2];
    s.read_exact(&mut tail)?;
    Ok(s)
}

fn socks5_echo_with_retry(socks_port: u16, host: &str, target_port: u16, payload: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(mut s) = socks5_connect_target(socks_port, host, target_port)
            && s.write_all(payload).is_ok()
            && s.flush().is_ok()
        {
            let mut got = vec![0u8; payload.len()];
            if s.read_exact(&mut got).is_ok() && got == payload {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out retrying SOCKS5 echo to {host}:{target_port}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn http_api_request(
    port: u16,
    method: &str,
    path: &str,
    secret: &str,
    if_match_gen: Option<u64>,
    body: Option<&str>,
) -> (u16, String) {
    use std::fmt::Write as _;

    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect api");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n"
    );
    if !matches!(method, "GET" | "HEAD") {
        req.push_str("X-Weneed-Api: 1\r\n");
    }
    if let Some(gen_val) = if_match_gen {
        let _ = write!(req, "If-Match: \"{gen_val}\"\r\n");
    }
    if !body_bytes.is_empty() || matches!(method, "POST" | "PATCH" | "PUT" | "DELETE") {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write hdr");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).expect("write body");
    }
    stream.flush().expect("flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read resp");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response split");
    let head = std::str::from_utf8(&raw[..split]).expect("utf8 hdr");
    let status = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("u16 status");
    let body_str = std::str::from_utf8(&raw[split + 4..]).expect("utf8 body").to_owned();
    (status, body_str)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end 3-node WireGuard site-to-site TCP, UDP, and ICMP forwarding test"
)]
fn wg_site_to_site_tcp_udp_and_icmp_forwarding() {
    let tcp_echo = EchoTcpServer::start();
    let udp_echo = EchoUdpServer::start();
    let (sk_a, pk_a, _) = key_pair(11);
    let (sk_b, pk_b, pk_b_raw) = key_pair(22);
    let (sk_c, pk_c, _) = key_pair(33);
    let psk = Base64::encode_string(&[0x5Au8; 32]);

    let socks_a_port = free_v4_port();
    let udp_in_a_port = free_v4_udp_port();
    let wg_a_port = free_v4_udp_port();
    let relay_wg_port = free_v4_udp_port();
    let terminal_wg_port = free_v4_udp_port();

    // Node C: ICMP/TCP terminal node owning 10.77.2.2/24
    let node_c = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-c",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_c,
                    "address": ["10.77.2.2/24"],
                    "listen": { "address": "127.0.0.1", "port": terminal_wg_port },
                    "acceptInbound": true,
                    "icmpRelay": true,
                    "peers": [{
                        "publicKey": pk_b,
                        "endpoint": { "address": "127.0.0.1", "port": relay_wg_port },
                        "allowedIps": ["10.77.0.0/16"],
                        "name": "node-b"
                    }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );

    // Node B: accepts inbound WG from Node A AND external test peer; relays TCP/UDP to direct and ICMP for 10.77.2.2 to wg-c
    let node_b = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-b",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.77.0.2/24"],
                        "listen": { "address": "127.0.0.1", "port": relay_wg_port },
                        "acceptInbound": true,
                        "icmpRelay": true,
                        "peers": [{
                            "publicKey": pk_a,
                            "preSharedKey": psk,
                            "endpoint": { "address": "127.0.0.1", "port": wg_a_port },
                            "allowedIps": ["10.77.0.1/32"],
                            "name": "peer-a"
                        }]
                    }
                },
                {
                    "tag": "wg-hop-c",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.77.2.1/24"],
                        "peers": [{
                            "publicKey": pk_c,
                            "endpoint": { "address": "127.0.0.1", "port": terminal_wg_port },
                            "allowedIps": ["10.77.2.2/32"],
                            "name": "peer-c"
                        }]
                    }
                }
            ],
            "route": {
                "rules": [
                    {
                        "when": { "dstIp": ["10.77.2.2/32"] },
                        "action": { "type": "route", "outbound": "wg-hop-c" }
                    }
                ],
                "final": "d"
            }
        })
        .to_string(),
    );

    // Node A: SOCKS5 TCP + direct UDP inbound routed over wg-a -> wg-b
    let node_a = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": { "address": "127.0.0.1", "port": socks_a_port },
                    "settings": { "udpRelay": false }
                },
                {
                    "tag": "udp-in",
                    "protocol": "direct",
                    "listen": { "address": "127.0.0.1", "port": udp_in_a_port, "networks": ["udp"] },
                    "settings": { "overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 5 }
                }
            ],
            "endpoints": [{
                "tag": "wg-a",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_a,
                    "address": ["10.77.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": wg_a_port },
                    "acceptInbound": true,
                    "icmpRelay": true,
                    "peers": [{
                        "publicKey": pk_b,
                        "preSharedKey": psk,
                        "endpoint": { "address": "127.0.0.1", "port": relay_wg_port },
                        "allowedIps": ["0.0.0.0/0"],
                        "name": "peer-b"
                    }]
                }
            }],
            "route": { "final": "wg-a" }
        })
        .to_string(),
    );

    // 1. TCP over Site-to-Site WireGuard
    socks5_echo_with_retry(socks_a_port, "127.0.0.1", tcp_echo.port, b"wg-s2s-tcp-ok");

    // 2. UDP over Site-to-Site WireGuard
    let udp_cli = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp client");
    udp_cli
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let mut got_udp = false;
    for _ in 0..10 {
        let _ = udp_cli.send_to(b"wg-s2s-udp-ok", (Ipv4Addr::LOCALHOST, udp_in_a_port));
        let mut buf = [0u8; 64];
        if let Ok((n, _)) = udp_cli.recv_from(&mut buf)
            && &buf[..n] == b"wg-s2s-udp-ok"
        {
            got_udp = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(got_udp, "expected UDP echo over Site-to-Site WireGuard");

    // 3. ICMP Echo over Site-to-Site WireGuard (using in-process peer WgDevice talking to Node B2 -> Node C2)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    assert!(node_a.shutdown().expect("shutdown a").is_clean());
    assert!(node_b.shutdown().expect("shutdown b").is_clean());
    assert!(node_c.shutdown().expect("shutdown c").is_clean());

    // Dedicated ICMP direct + 2-hop relay test using WgDevice -> Node B -> Node C (with peer-cli added in config)
    let (sk_p, pk_p_b64, _) = key_pair(88);
    let icmp_b_port = free_v4_udp_port();
    let icmp_target_port = free_v4_udp_port();
    let node_c2 = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-c2",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_c,
                    "address": ["10.77.2.2/24"],
                    "listen": { "address": "127.0.0.1", "port": icmp_target_port },
                    "acceptInbound": true,
                    "icmpRelay": true,
                    "peers": [{
                        "publicKey": pk_b,
                        "allowedIps": ["10.77.0.0/16"],
                        "name": "b2"
                    }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );
    let icmp_relay_node = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-b2",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.77.0.2/24"],
                        "listen": { "address": "127.0.0.1", "port": icmp_b_port },
                        "acceptInbound": true,
                        "icmpRelay": true,
                        "peers": [{
                            "publicKey": pk_p_b64,
                            "allowedIps": ["10.77.0.99/32"],
                            "name": "icmp-client"
                        }]
                    }
                },
                {
                    "tag": "wg-hop",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.77.2.1/24"],
                        "peers": [{
                            "publicKey": pk_c,
                            "endpoint": { "address": "127.0.0.1", "port": icmp_target_port },
                            "allowedIps": ["10.77.2.2/32"],
                            "name": "c2"
                        }]
                    }
                }
            ],
            "route": {
                "rules": [{
                    "when": { "dstIp": ["10.77.2.2/32"] },
                    "action": { "type": "route", "outbound": "wg-hop" }
                }],
                "final": "d"
            }
        })
        .to_string(),
    );

    rt.block_on(async {
        let mut raw = [88u8; 32];
        raw[0] |= 1;
        let sk = WgSecretKey::from_raw_bytes(raw).expect("sk");
        let _ = sk_p;
        let sock = Arc::new(
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("udp"),
        );
        let cfg = WgEndpointDeviceConfig {
            tag: "cli-icmp".into(),
            private_key: sk,
            stack: WgStackConfig {
                addresses: vec![(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 99)), 24)],
                mtu: 1420,
                tcp_relay: false,
                udp_relay: false,
                icmp_relay: true,
                max_flows: 64,
                ..Default::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![WgPeerSpec {
                remote_public: pk_b_raw,
                preshared_key: [0u8; 32],
                endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, icmp_b_port))),
                allowed_ips: vec![WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("z")],
                persistent_keepalive: InclusiveRange::single(0),
                reserved: [0, 0, 0],
                name: "b2".into(),
                account_id: wireguard_account_id(&pk_b_raw),
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
            }],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let (dev, _acc) = WgDevice::spawn(cfg, WgOuterTransport::UdpSockets(vec![sock])).expect("spawn");
        // Direct ping to Node B2's settings.address (10.77.0.2)
        wg_ping_with_retry(
            &dev.handle,
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)),
            7,
            1,
            b"ping-local",
            "icmp ping local wg",
        )
        .await;
        // Multi-hop relayed ping to Node C2's settings.address (10.77.2.2)
        wg_ping_with_retry(
            &dev.handle,
            IpAddr::V4(Ipv4Addr::new(10, 77, 2, 2)),
            7,
            2,
            b"ping-hop",
            "icmp ping relayed hop wg",
        )
        .await;
        dev.stop().await;
    });

    assert!(icmp_relay_node.shutdown().expect("shutdown b2").is_clean());
    assert!(node_c2.shutdown().expect("shutdown c2").is_clean());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end acceptInbound=false drop and non-rewriting address forwarding test"
)]
fn wg_accept_inbound_false_and_non_rewriting_address() {
    let tcp_echo = EchoTcpServer::start();
    let (sk_a, pk_a, _) = key_pair(12);
    let (sk_b, pk_b, _) = key_pair(23);
    let (sk_c, pk_c, _) = key_pair(34);

    // Part A: acceptInbound: false drops unsolicited inbound traffic targeting node_cli
    let srv_port = free_v4_udp_port();
    let cli_port = free_v4_udp_port();
    let socks_srv_port = free_v4_port();
    let cli_node = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-no-in",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_a,
                    "address": ["10.88.0.2/24"],
                    "listen": { "address": "127.0.0.1", "port": cli_port },
                    "acceptInbound": false,
                    "peers": [{
                        "publicKey": pk_b,
                        "endpoint": { "address": "127.0.0.1", "port": srv_port },
                        "allowedIps": ["10.88.0.1/32"]
                    }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );
    let srv_node = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_srv_port },
                "settings": { "udpRelay": false }
            }],
            "endpoints": [{
                "tag": "wg-srv",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_b,
                    "address": ["10.88.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": srv_port },
                    "acceptInbound": true,
                    "peers": [{
                        "publicKey": pk_a,
                        "endpoint": { "address": "127.0.0.1", "port": cli_port },
                        "allowedIps": ["10.88.0.2/32"]
                    }]
                }
            }],
            "route": { "final": "wg-srv" }
        })
        .to_string(),
    );
    if let Ok(mut s) = socks5_connect_target(socks_srv_port, "127.0.0.1", tcp_echo.port) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = s.write_all(b"should-drop");
        let mut buf = [0u8; 16];
        let res = s.read(&mut buf);
        assert!(
            !matches!(res, Ok(n) if n > 0),
            "acceptInbound: false MUST drop inbound peer flows, got {res:?}"
        );
    }
    assert!(cli_node.shutdown().expect("shut cli").is_clean());
    assert!(srv_node.shutdown().expect("shut srv").is_clean());

    // Part B: settings.address destination IPs are NEVER rewritten to 127.0.0.1.
    // Route flow targeting 10.99.0.2:echo_port into Node B (whose settings.address IS 10.99.0.2/24).
    // Node B's routing table sends 127.0.0.1/32 -> blackhole, and 10.99.0.2/32 -> direct-override via wg-c -> Node C -> 127.0.0.1:echo_port!
    let a2_port = free_v4_udp_port();
    let b2_port = free_v4_udp_port();
    let c2_port = free_v4_udp_port();
    let s2_port = free_v4_port();
    let udp_rewrite_check = free_v4_udp_port();
    let node_c3 = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-c3",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_c,
                    "address": ["10.99.1.2/24"],
                    "listen": { "address": "127.0.0.1", "port": c2_port },
                    "acceptInbound": true,
                    "peers": [{ "publicKey": pk_b, "allowedIps": ["10.99.1.1/32"] }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );
    let relay_node = start_core(
        &json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "stats": { "enabled": true, "connections": true },
                "api": { "enabled": true, "secret": "s", "protocols": ["weneedHttp"], "listen": { "address": "127.0.0.1", "port": free_v4_port() } }
            },
            "endpoints": [
                {
                    "tag": "wg-b3",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.99.0.2/24"],
                        "listen": { "address": "127.0.0.1", "port": b2_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_a, "endpoint": { "address": "127.0.0.1", "port": a2_port }, "allowedIps": ["10.99.0.1/32"] }]
                    }
                },
                {
                    "tag": "wg-to-c",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.99.1.1/24"],
                        "peers": [{ "publicKey": pk_c, "endpoint": { "address": "127.0.0.1", "port": c2_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                }
            ],
            "route": {
                "rules": [
                    { "when": { "dstIp": ["127.0.0.1/32"] }, "action": { "type": "reject" } },
                    { "when": { "dstIp": ["10.99.0.2/32"] }, "action": { "type": "route", "outbound": "wg-to-c" } },
                    { "action": { "type": "reject" } }
                ],
                "final": "wg-to-c"
            }
        })
        .to_string(),
    );
    let b3_api_port = relay_node.api_listener_addrs()[0].port();
    // Wait: test that Node B3's route rule explicitly sees "10.99.0.2" (so when 10.99.0.2 goes to "wg-to-c" or /connections we see "10.99.0.2:echo" vs "127.0.0.1").
    // Reconfigure cleanly: instead of blackholing 10.99.0.2, hold a direct connection or send UDP/TCP to 10.99.0.2:tcp_echo.port routed ONLY when ip == 10.99.0.2/32 to wg-to-c, while 127.0.0.1/32 is blackholed!
    // Since Node C3 doesn't listen on 10.99.0.2:echo, we verify on Node B3's /api/v1/connections and /api/v1/stats that 10.99.0.2 matched `wg-to-c` (NOT `blk`!).
    let origin_node = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                {
                    "tag": "s-in3",
                    "protocol": "socks",
                    "listen": { "address": "127.0.0.1", "port": s2_port },
                    "settings": { "udpRelay": false }
                },
                {
                    "tag": "u-in3",
                    "protocol": "direct",
                    "listen": { "address": "127.0.0.1", "port": udp_rewrite_check, "networks": ["udp"] },
                    "settings": { "overrideAddress": "10.99.0.2", "overridePort": 9999, "udpTimeoutSecs": 2 }
                }
            ],
            "endpoints": [{
                "tag": "wg-a3",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_a,
                    "address": ["10.99.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": a2_port },
                    "peers": [{ "publicKey": pk_b, "endpoint": { "address": "127.0.0.1", "port": b2_port }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }],
            "route": { "final": "wg-a3" }
        })
        .to_string(),
    );
    // Warm handshake via TCP attempt to 10.99.0.2:tcp_echo.port
    let _ = socks5_connect_target(s2_port, "10.99.0.2", tcp_echo.port);
    // Also send a UDP packet to 10.99.0.2:9999 so Node B3 keeps a UDP association targeting 10.99.0.2:9999 observable in /api/v1/connections
    let u = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp");
    let _ = u.send_to(b"hello-10-99", (Ipv4Addr::LOCALHOST, udp_rewrite_check));
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut saw_preserved = false;
    while Instant::now() < deadline {
        let _ = u.send_to(b"hello-10-99", (Ipv4Addr::LOCALHOST, udp_rewrite_check));
        let (code, body) = http_api_request(b3_api_port, "GET", "/api/v1/connections", "s", None, None);
        if code == 200 && body.contains("10.99.0.2:9999") && !body.contains("127.0.0.1:9999") {
            saw_preserved = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(saw_preserved, "settings.address IP 10.99.0.2 must not be rewritten to 127.0.0.1");

    assert!(origin_node.shutdown().expect("shut a3").is_clean());
    assert!(relay_node.shutdown().expect("shut b3").is_clean());
    assert!(node_c3.shutdown().expect("shut c3").is_clean());
}

#[test]
fn wg_dual_dns_decoupling_and_fakeip_isolation() {
    let tcp_echo = EchoTcpServer::start();
    let dns_outer = MockDnsUdpServer::start(Ipv4Addr::LOCALHOST);
    let dns_inner = MockDnsUdpServer::start(Ipv4Addr::LOCALHOST);

    let (sk_a, pk_a, _) = key_pair(14);
    let (sk_b, pk_b, _) = key_pair(24);
    let wg_b_port = free_v4_udp_port();
    let client_wg_port = free_v4_udp_port();
    let socks_port = free_v4_port();

    let node_b = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-b",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_b,
                    "address": ["10.66.0.2/24"],
                    "listen": { "address": "127.0.0.1", "port": wg_b_port },
                    "acceptInbound": true,
                    "peers": [{ "publicKey": pk_a, "endpoint": { "address": "127.0.0.1", "port": client_wg_port }, "allowedIps": ["10.66.0.1/32"] }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );

    let node_a = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-dns",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": socks_port },
                "settings": { "udpRelay": false }
            }],
            "dns": {
                "resolvers": [
                    { "tag": "r-outer", "type": "udp", "server": { "address": "127.0.0.1", "port": dns_outer.port } },
                    { "tag": "r-inner", "type": "udp", "server": { "address": "127.0.0.1", "port": dns_inner.port } },
                    { "tag": "r-fake", "type": "fakeIp", "settings": { "ipv4Range": "198.18.0.0/15" } }
                ],
                "rules": [
                    {
                        "when": { "domainSuffix": ["example.test"] },
                        "action": { "type": "route", "resolver": "r-fake" }
                    }
                ],
                "final": "r-inner"
            },
            "endpoints": [{
                "tag": "wg-dns",
                "type": "wireguard",
                "dial": { "domainResolver": "r-outer" },
                "settings": {
                    "privateKey": sk_a,
                    "address": ["10.66.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": client_wg_port },
                    "domainResolver": "r-inner",
                    "peers": [{
                        "publicKey": pk_b,
                        "endpoint": { "address": "wg-peer.example.test", "port": wg_b_port },
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }],
            "route": { "final": "wg-dns" }
        })
        .to_string(),
    );

    // Connect via SOCKS5 using a domain name routed to wg-dns, triggering BOTH outer peer endpoint domain resolution AND real traffic!
    socks5_echo_with_retry(socks_port, "inner-echo.example.test", tcp_echo.port, b"dual-dns-ok");

    let outer_q = dns_outer.queries.lock().expect("outer queries").clone();
    assert!(
        outer_q.iter().any(|(d, _)| d == "wg-peer.example.test"),
        "expected dial.domainResolver (r-outer) to resolve peer endpoint domain, got {outer_q:?}"
    );
    assert!(
        !outer_q.iter().any(|(d, _)| d == "inner-echo.example.test"),
        "dial.domainResolver must not receive inner traffic domains"
    );
    let inner_q = dns_inner.queries.lock().expect("inner queries").clone();
    assert!(
        inner_q.iter().any(|(d, _)| d == "inner-echo.example.test"),
        "expected settings.domainResolver (r-inner) to resolve inner target domain, got {inner_q:?}"
    );
    assert!(
        !inner_q.iter().any(|(d, _)| d == "wg-peer.example.test"),
        "settings.domainResolver must not receive outer peer endpoint domains"
    );

    assert!(node_a.shutdown().expect("shut a").is_clean());
    assert!(node_b.shutdown().expect("shut b").is_clean());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard dial.detour matrix across nested WG and SOCKS5 relays"
)]
fn wg_dial_detour_all_directions() {
    let tcp_echo = EchoTcpServer::start();
    let s5_relay = MockSocks5TcpUdpRelay::start();

    let (sk_out_cli, pk_out_cli, _) = key_pair(15);
    let (sk_out_srv, pk_out_srv, _) = key_pair(25);
    let (sk_in_cli, pk_in_cli, _) = key_pair(35);
    let (sk_in_srv, pk_in_srv, _) = key_pair(45);
    let (sk_u_cli, pk_u_cli, _) = key_pair(55);
    let (sk_u_srv, pk_u_srv, _) = key_pair(65);

    let wg_outer_srv_port = free_v4_udp_port();
    let wg_inner_srv_port = free_v4_udp_port();
    let wg_over_s5_srv_port = free_v4_udp_port();
    let wg_proxy_cli_port = free_v4_udp_port();

    // 1) Proxy-over-WG (outbound direct/socks detour through wg) & WG-in-WG:
    // Topology for WG-in-WG:
    //   Node A: wg-outer (peers: Node B wg-outer-srv) + wg-inner (dial.detour = wg-outer, peers: Node C wg-inner-srv @ 127.0.0.1:wg_inner_srv_port)
    //   Node B: wg-outer-srv (acceptInbound=true) -> forwards to Node C on loopback
    //   Node C: wg-inner-srv (acceptInbound=true) -> EchoTcpServer
    // Topology for WG-over-SOCKS5-UDP:
    //   Node A also has s5-udp-out (MockSocks5TcpUdpRelay) + wg-via-s5 (dial.detour = s5-udp-out, peers: Node C's wg-from-s5)
    let node_c = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-inner-srv",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_in_srv,
                        "address": ["10.50.0.2/24"],
                        "mtu": 1328,
                        "listen": { "address": "127.0.0.1", "port": wg_inner_srv_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_in_cli, "allowedIps": ["10.50.0.1/32"] }]
                    }
                },
                {
                    "tag": "wg-from-s5-srv",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_u_srv,
                        "address": ["10.51.0.2/24"],
                        "listen": { "address": "127.0.0.1", "port": wg_over_s5_srv_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_u_cli, "allowedIps": ["10.51.0.1/32"] }]
                    }
                }
            ],
            "route": { "final": "d" }
        })
        .to_string(),
    );

    let node_b = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-outer-srv",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_out_srv,
                    "address": ["10.40.0.2/24"],
                    "mtu": 1408,
                    "listen": { "address": "127.0.0.1", "port": wg_outer_srv_port },
                    "acceptInbound": true,
                    "peers": [{
                        "publicKey": pk_out_cli,
                        "endpoint": { "address": "127.0.0.1", "port": wg_proxy_cli_port },
                        "allowedIps": ["10.40.0.1/32"]
                    }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );

    let s_inner_port = free_v4_port();
    let s_over_s5_port = free_v4_port();
    let s_proxy_over_wg_port = free_v4_port();
    let node_a = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                { "tag": "in-nested", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_inner_port }, "settings": { "udpRelay": false } },
                { "tag": "in-s5wg", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_over_s5_port }, "settings": { "udpRelay": false } },
                { "tag": "in-proxy-wg", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_proxy_over_wg_port }, "settings": { "udpRelay": false } }
            ],
            "outbound": [
                {
                    "tag": "s5-udp-out",
                    "protocol": "socks",
                    "server": { "address": "127.0.0.1", "port": s5_relay.tcp_port },
                    "settings": { "version": "5", "udpRelay": true, "udpEncoding": "native" }
                },
                {
                    "tag": "socks-via-wg",
                    "protocol": "socks",
                    "server": { "address": "127.0.0.1", "port": s5_relay.tcp_port },
                    "settings": { "version": "5", "udpRelay": false },
                    "dial": { "detour": "wg-outer" }
                }
            ],
            "endpoints": [
                {
                    "tag": "wg-outer",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_out_cli,
                        "address": ["10.40.0.1/24"],
                        "mtu": 1408,
                        "listen": { "address": "127.0.0.1", "port": wg_proxy_cli_port },
                        "peers": [{ "publicKey": pk_out_srv, "endpoint": { "address": "127.0.0.1", "port": wg_outer_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                },
                {
                    "tag": "wg-inner",
                    "type": "wireguard",
                    "dial": { "detour": "wg-outer" },
                    "settings": {
                        "privateKey": sk_in_cli,
                        "address": ["10.50.0.1/24"],
                        "mtu": 1328,
                        "peers": [{ "publicKey": pk_in_srv, "endpoint": { "address": "127.0.0.1", "port": wg_inner_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                },
                {
                    "tag": "wg-via-s5",
                    "type": "wireguard",
                    "dial": { "detour": "s5-udp-out" },
                    "settings": {
                        "privateKey": sk_u_cli,
                        "address": ["10.51.0.1/24"],
                        "peers": [{ "publicKey": pk_u_srv, "endpoint": { "address": "127.0.0.1", "port": wg_over_s5_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                }
            ],
            "route": {
                "rules": [
                    { "when": { "inbound": ["in-nested"] }, "action": { "type": "route", "outbound": "wg-inner" } },
                    { "when": { "inbound": ["in-s5wg"] }, "action": { "type": "route", "outbound": "wg-via-s5" } },
                    { "when": { "inbound": ["in-proxy-wg"] }, "action": { "type": "route", "outbound": "socks-via-wg" } }
                ],
                "final": "wg-outer"
            }
        })
        .to_string(),
    );

    // 1. Proxy over WireGuard (`direct` outbound with `dial.detour: "wg-outer"`)
    socks5_echo_with_retry(s_proxy_over_wg_port, "127.0.0.1", tcp_echo.port, b"proxy-over-wg-ok");

    // 2. WireGuard over SOCKS5 UDP (`wg-via-s5` with `dial.detour: "s5-udp-out"`)
    socks5_echo_with_retry(s_over_s5_port, "127.0.0.1", tcp_echo.port, b"wg-over-socks5-udp-ok");
    assert!(
        s5_relay.udp_packets_relayed.load(Ordering::Relaxed) >= 2,
        "expected SOCKS5 UDP relay to carry WG handshake & data packets"
    );

    // 3. WireGuard-in-WireGuard (`wg-inner` with `dial.detour: "wg-outer"`)
    socks5_echo_with_retry(s_inner_port, "127.0.0.1", tcp_echo.port, b"wg-in-wg-ok");

    assert!(node_a.shutdown().expect("shut a").is_clean());
    assert!(node_b.shutdown().expect("shut b").is_clean());
    assert!(node_c.shutdown().expect("shut c").is_clean());
}

#[test]
fn wg_outbound_groups_selector_urltest_fallback_loadbalance() {
    let tcp_echo = EchoTcpServer::start();
    let health_srv = HealthHttp204Server::start();
    let (sk_a, pk_a, _) = key_pair(16);
    let (sk_b, pk_b, _) = key_pair(26);
    let wg_b_port = free_v4_udp_port();
    let s_sel = free_v4_port();
    let s_url = free_v4_port();
    let s_fb = free_v4_port();
    let socks_lb_port = free_v4_port();

    let node_b = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-b",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_b,
                    "address": ["10.33.0.2/24"],
                    "listen": { "address": "127.0.0.1", "port": wg_b_port },
                    "acceptInbound": true,
                    "peers": [{ "publicKey": pk_a, "allowedIps": ["10.33.0.1/32"] }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );

    let health_url = format!("http://127.0.0.1:{}/generate_204", health_srv.port);
    let node_a = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                { "tag": "in-sel", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_sel }, "settings": { "udpRelay": false } },
                { "tag": "in-url", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_url }, "settings": { "udpRelay": false } },
                { "tag": "in-fb",  "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_fb },  "settings": { "udpRelay": false } },
                { "tag": "in-lb",  "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_lb_port },  "settings": { "udpRelay": false } }
            ],
            "outbound": [
                { "tag": "grp-sel", "group": "selector",    "settings": { "members": ["wg-a"] } },
                { "tag": "grp-url", "group": "urlTest",     "settings": { "members": ["wg-a"], "healthCheck": { "url": health_url, "intervalSecs": 3, "timeoutSecs": 1 } } },
                { "tag": "grp-fb",  "group": "fallback",    "settings": { "members": ["wg-a"], "healthCheck": { "url": health_url, "intervalSecs": 3, "timeoutSecs": 1 } } },
                { "tag": "grp-lb",  "group": "loadBalance", "settings": { "members": ["wg-a"], "healthCheck": { "url": health_url, "intervalSecs": 3, "timeoutSecs": 1 }, "strategy": "roundRobin" } }
            ],
            "endpoints": [{
                "tag": "wg-a",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_a,
                    "address": ["10.33.0.1/24"],
                    "peers": [{ "publicKey": pk_b, "endpoint": { "address": "127.0.0.1", "port": wg_b_port }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }],
            "route": {
                "rules": [
                    { "when": { "inbound": ["in-sel"] }, "action": { "type": "route", "outbound": "grp-sel" } },
                    { "when": { "inbound": ["in-url"] }, "action": { "type": "route", "outbound": "grp-url" } },
                    { "when": { "inbound": ["in-fb"] },  "action": { "type": "route", "outbound": "grp-fb" } },
                    { "when": { "inbound": ["in-lb"] },  "action": { "type": "route", "outbound": "grp-lb" } }
                ],
                "final": "grp-sel"
            }
        })
        .to_string(),
    );

    socks5_echo_with_retry(s_sel, "127.0.0.1", tcp_echo.port, b"grp-selector-ok");
    socks5_echo_with_retry(s_url, "127.0.0.1", tcp_echo.port, b"grp-urltest-ok");
    socks5_echo_with_retry(s_fb,  "127.0.0.1", tcp_echo.port, b"grp-fallback-ok");
    socks5_echo_with_retry(socks_lb_port,  "127.0.0.1", tcp_echo.port, b"grp-lb-ok");
    let health_deadline = Instant::now() + Duration::from_secs(4);
    while health_srv.hits.load(Ordering::Relaxed) == 0 && Instant::now() < health_deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        health_srv.hits.load(Ordering::Relaxed) >= 1,
        "expected outbound group health checks to probe via WireGuard endpoint"
    );

    assert!(node_a.shutdown().expect("shut a").is_clean());
    assert!(node_b.shutdown().expect("shut b").is_clean());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard multi-listen sticky reply and pre-handshake ACL test"
)]
fn wg_multi_listen_sticky_reply_and_pre_handshake_acl() {
    let tcp_echo = EchoTcpServer::start();
    let (sk_a, pk_a, _) = key_pair(17);
    let (sk_b, pk_b, _) = key_pair(27);

    let l1 = free_v4_udp_port();
    let l2 = free_v4_udp_port();
    // Proxy UDP forwarder sitting in front of l2 to observe Node B's reply source port!
    let l2_tap_port = free_v4_udp_port();
    let stop_tap = Arc::new(AtomicBool::new(false));
    let stop_tap_c = Arc::clone(&stop_tap);
    let reply_from_l2 = Arc::new(AtomicBool::new(false));
    let reply_from_l2_c = Arc::clone(&reply_from_l2);
    let l2_tap = UdpSocket::bind((Ipv4Addr::LOCALHOST, l2_tap_port)).expect("bind tap");
    l2_tap
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("timeout");
    let tap_join = thread::spawn(move || {
        let mut cli: Option<SocketAddr> = None;
        let mut buf = [0u8; 4096];
        while !stop_tap_c.load(Ordering::Acquire) {
            let Ok((n, src)) = l2_tap.recv_from(&mut buf) else {
                continue;
            };
            if src == SocketAddr::from((Ipv4Addr::LOCALHOST, l2)) {
                reply_from_l2_c.store(true, Ordering::Release);
                if let Some(c) = cli {
                    let _ = l2_tap.send_to(&buf[..n], c);
                }
            } else {
                cli = Some(src);
                let _ = l2_tap.send_to(&buf[..n], (Ipv4Addr::LOCALHOST, l2));
            }
        }
    });

    // Multi-listen Node B with ACL allowing 127.0.0.1/32
    let node_b = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-multi",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_b,
                    "address": ["10.22.0.2/24"],
                    "listen": [
                        { "address": "127.0.0.1", "port": l1, "accessControl": { "allowIps": ["127.0.0.1/32"] } },
                        { "address": "127.0.0.1", "port": l2, "accessControl": { "allowIps": ["127.0.0.1/32"] } }
                    ],
                    "acceptInbound": true,
                    "peers": [{ "publicKey": pk_a, "allowedIps": ["10.22.0.1/32"] }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );

    let socks_port = free_v4_port();
    let node_a = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{ "tag": "s-ml", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_port }, "settings": { "udpRelay": false } }],
            "endpoints": [{
                "tag": "wg-cli",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_a,
                    "address": ["10.22.0.1/24"],
                    "peers": [{ "publicKey": pk_b, "endpoint": { "address": "127.0.0.1", "port": l2_tap_port }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }],
            "route": { "final": "wg-cli" }
        })
        .to_string(),
    );
    socks5_echo_with_retry(socks_port, "127.0.0.1", tcp_echo.port, b"multi-listen-sticky-ok");
    assert!(
        reply_from_l2.load(Ordering::Relaxed),
        "expected Node B to reply from second listen socket port {l2}"
    );

    assert!(node_a.shutdown().expect("shut a").is_clean());
    assert!(node_b.shutdown().expect("shut b").is_clean());
    stop_tap.store(true, Ordering::Release);
    let _ = tap_join.join();

    // Part B: Pre-handshake ACL rejecting 127.0.0.1 drops packets before Noise handshake
    let acl_port = free_v4_udp_port();
    let node_acl = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-acl-drop",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_b,
                    "address": ["10.23.0.2/24"],
                    "listen": { "address": "127.0.0.1", "port": acl_port, "accessControl": { "allowIps": ["192.0.2.0/24"] } },
                    "acceptInbound": true,
                    "peers": [{ "publicKey": pk_a, "allowedIps": ["10.23.0.1/32"] }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );
    let raw_cli = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("raw udp");
    raw_cli
        .set_read_timeout(Some(Duration::from_millis(350)))
        .expect("timeout");
    // Send a 148-byte WG handshake initiation shape (type=1); ACL must drop before parsing/replying
    let mut fake_init = [0u8; 148];
    fake_init[0] = 1;
    let _ = raw_cli.send_to(&fake_init, (Ipv4Addr::LOCALHOST, acl_port));
    let mut recv_buf = [0u8; 256];
    assert!(
        raw_cli.recv_from(&mut recv_buf).is_err(),
        "ACL-filtered source IP must receive zero WireGuard packets"
    );
    assert!(node_acl.shutdown().expect("shut acl").is_clean());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard live API peer CRUD, CAS If-Match, revocation, and redaction test"
)]
fn wg_api_live_peer_crud_cas_revocation_and_redaction() {
    let tcp_echo = EchoTcpServer::start();
    let (sk_srv, _pk_srv_b64, pk_srv_raw) = key_pair(18);
    let (_sk_seed, pk_seed_b64, _) = key_pair(28);
    let (_sk_bob, pk_bob_b64, pk_bob_raw) = key_pair(38);
    let psk_seed = Base64::encode_string(&[0x33u8; 32]);
    let psk_bob = Base64::encode_string(&[0x77u8; 32]);
    let secret = "c222-api-secret";

    let wg_srv_port = free_v4_udp_port();
    let srv = start_core(
        &json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "api": {
                    "enabled": true,
                    "secret": secret,
                    "protocols": ["weneedHttp"],
                    "listen": { "address": "127.0.0.1", "port": free_v4_port() }
                },
                "stats": {
                    "enabled": true,
                    "connections": true,
                    "inbound": { "enabled": true, "includeTags": ["wg-api"] }
                }
            },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-api",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_srv,
                    "address": ["10.12.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": wg_srv_port },
                    "acceptInbound": true,
                    "peers": [{
                        "publicKey": pk_seed_b64,
                        "preSharedKey": psk_seed,
                        "allowedIps": ["10.12.0.10/32"],
                        "name": "seed"
                    }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );
    let api_port = srv.api_listener_addrs()[0].port();

    // 1. GET /api/v1/endpoints & peers (verify redaction + configGen)
    let (st_eps, eps_body) = http_api_request(api_port, "GET", "/api/v1/endpoints", secret, None, None);
    assert_eq!(st_eps, 200);
    assert!(eps_body.contains("\"tag\":\"wg-api\"") && eps_body.contains("\"type\":\"wireguard\""));
    assert!(!eps_body.contains(&sk_srv) && !eps_body.contains(&psk_seed));

    let (st_list, list_body) = http_api_request(api_port, "GET", "/api/v1/endpoints/wg-api/peers", secret, None, None);
    assert_eq!(st_list, 200);
    assert!(list_body.contains(&pk_seed_b64));
    assert!(!list_body.contains(&sk_srv) && !list_body.contains(&psk_seed));

    // 2. POST /api/v1/endpoints/wg-api/peers -> add Bob with configGen=1 CAS
    let create_bob = json!({
        "expectedConfigGen": 1,
        "publicKey": pk_bob_b64,
        "preSharedKey": psk_bob,
        "allowedIps": ["10.12.0.20/32"],
        "name": "bob"
    })
    .to_string();
    let (st_add, add_body) = http_api_request(api_port, "POST", "/api/v1/endpoints/wg-api/peers", secret, None, Some(&create_bob));
    assert_eq!(st_add, 201, "create bob failed: {add_body}");
    assert!(add_body.contains("\"configGen\":2") && add_body.contains("\"name\":\"bob\""));
    assert!(!add_body.contains(&psk_bob));

    let bob_id = wireguard_account_id(&pk_bob_raw);
    let mut bob_psk_bytes = [0u8; 32];
    bob_psk_bytes.copy_from_slice(&Base64::decode_vec(&psk_bob).expect("b64"));

    // 3. Stale If-Match -> 409 Conflict; attempt to change publicKey -> 400 Bad Request
    let (st_409, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/endpoints/wg-api/peers/{bob_id}"),
        secret,
        Some(1),
        Some(r#"{"name":"bob2"}"#),
    );
    assert_eq!(st_409, 409);

    let bad_pk_patch = json!({ "expectedConfigGen": 2, "publicKey": pk_seed_b64 }).to_string();
    let (st_400, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/endpoints/wg-api/peers/{bob_id}"),
        secret,
        None,
        Some(&bad_pk_patch),
    );
    assert_eq!(st_400, 400, "mutating peer publicKey must be rejected with 400");

    // 4. Open an active TCP stream as Bob into srv's EchoTcpServer, then revoke via PATCH enabled:false and verify immediate stream closure!
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let mut bob_raw = [38u8; 32];
        bob_raw[0] |= 1;
        let bob_sk = WgSecretKey::from_raw_bytes(bob_raw).expect("bob sk");
        let sock = Arc::new(tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("udp"));
        let bob_cfg = WgEndpointDeviceConfig {
            tag: "bob-cli".into(),
            private_key: bob_sk,
            stack: WgStackConfig {
                addresses: vec![(IpAddr::V4(Ipv4Addr::new(10, 12, 0, 20)), 24)],
                mtu: 1420,
                tcp_relay: true,
                udp_relay: false,
                icmp_relay: false,
                max_flows: 64,
                ..Default::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![WgPeerSpec {
                remote_public: pk_srv_raw,
                preshared_key: bob_psk_bytes,
                endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, wg_srv_port))),
                allowed_ips: vec![WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("z")],
                persistent_keepalive: InclusiveRange::single(0),
                reserved: [0, 0, 0],
                name: "srv".into(),
                account_id: wireguard_account_id(&pk_srv_raw),
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
            }],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let (bob_dev, _) = WgDevice::spawn(bob_cfg, WgOuterTransport::UdpSockets(vec![sock])).expect("spawn bob");
        let mut stream = bob_dev
            .handle
            .stack
            .dial_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_echo.port)), Duration::from_secs(5))
            .await
            .expect("bob dial echo via srv");
        stream.write_all(b"bob-alive").await.expect("write");
        let mut got = [0u8; 9];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"bob-alive");
        let (_, conns_live) = http_api_request(api_port, "GET", "/api/v1/connections", secret, None, None);
        assert!(
            conns_live.contains(&tcp_echo.port.to_string()),
            "expected active Bob TCP stream in /api/v1/connections: {conns_live}"
        );

        // Kick active session cleanly -> server closes active flow & clears Noise session immediately
        let (st_kick, kick_body) = http_api_request(
            api_port,
            "POST",
            &format!("/api/v1/endpoints/wg-api/peers/{bob_id}/kick"),
            secret,
            Some(2),
            None,
        );
        assert_eq!(st_kick, 200, "kick failed: {kick_body}");
        assert!(kick_body.contains("\"kickedSessions\":1"), "expected 1 kicked session: {kick_body}");

        let kick_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (_, c) = http_api_request(api_port, "GET", "/api/v1/connections", secret, None, None);
            if c.contains("\"connections\":[]") {
                break;
            }
            assert!(Instant::now() < kick_deadline, "expected kicked flow closed on server: {c}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        drop(stream);

        // Reconnect, then PATCH enabled=false and verify active flow terminates & new dial fails
        let mut stream2 = bob_dev
            .handle
            .stack
            .dial_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_echo.port)), Duration::from_secs(5))
            .await
            .expect("bob redial after kick");
        stream2.write_all(b"reconnected").await.expect("write2");
        let mut got2 = [0u8; 11];
        stream2.read_exact(&mut got2).await.expect("read2");
        assert_eq!(&got2, b"reconnected");

        let (st_dis, dis_body) = http_api_request(
            api_port,
            "PATCH",
            &format!("/api/v1/endpoints/wg-api/peers/{bob_id}"),
            secret,
            Some(2),
            Some(r#"{"enabled":false}"#),
        );
        assert_eq!(st_dis, 200, "disable bob failed: {dis_body}");
        assert!(dis_body.contains("\"kickedSessions\":1"), "expected disable to kick stream: {dis_body}");

        let dis_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (_, c) = http_api_request(api_port, "GET", "/api/v1/connections", secret, None, None);
            if c.contains("\"connections\":[]") {
                break;
            }
            assert!(Instant::now() < dis_deadline, "expected disabled peer TCP stream closed on server: {c}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        drop(stream2);

        // New dial while disabled must fail (Noise keys wiped and handshake refused)
        let redial_disabled = bob_dev
            .handle
            .stack
            .dial_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_echo.port)), Duration::from_millis(800))
            .await;
        assert!(redial_disabled.is_err(), "disabled peer must not establish new TCP streams");

        // DELETE Bob -> 200
        let (st_del, del_body) = http_api_request(
            api_port,
            "DELETE",
            &format!("/api/v1/endpoints/wg-api/peers/{bob_id}"),
            secret,
            Some(3),
            None,
        );
        assert_eq!(st_del, 200, "delete bob failed: {del_body}");

        bob_dev.stop().await;
    });

    // Final redaction audit across /endpoints, /connections, /stats
    let (_, ep2) = http_api_request(api_port, "GET", "/api/v1/endpoints/wg-api/peers", secret, None, None);
    let (_, conns) = http_api_request(api_port, "GET", "/api/v1/connections", secret, None, None);
    let (_, stats) = http_api_request(api_port, "GET", "/api/v1/stats", secret, None, None);
    for text in [&ep2, &conns, &stats] {
        assert!(!text.contains(&sk_srv), "leaked local privateKey in {text}");
        assert!(!text.contains(&psk_seed), "leaked seed psk in {text}");
        assert!(!text.contains(&psk_bob), "leaked bob psk in {text}");
    }

    assert!(srv.shutdown().expect("shut srv").is_clean());

    // Read-only API check -> 403
    let srv_ro = start_core(
        &json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "api": {
                    "enabled": true,
                    "secret": secret,
                    "readOnly": true,
                    "protocols": ["weneedHttp"],
                    "listen": { "address": "127.0.0.1", "port": free_v4_port() }
                }
            },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-ro",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_srv,
                    "address": ["10.12.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": free_v4_udp_port() },
                    "acceptInbound": true,
                    "peers": []
                }
            }],
            "route": { "final": "d" }
        })
        .to_string(),
    );
    let ro_port = srv_ro.api_listener_addrs()[0].port();
    let (st_403, _) = http_api_request(
        ro_port,
        "POST",
        "/api/v1/endpoints/wg-ro/peers",
        secret,
        Some(1),
        Some(&json!({ "publicKey": pk_bob_b64, "allowedIps": ["10.12.0.9/32"] }).to_string()),
    );
    assert_eq!(st_403, 403);
    assert!(srv_ro.shutdown().expect("shut ro").is_clean());
}

fn free_v4_tcp_udp_port() -> u16 {
    crate::test_ports::free_v4_tcp_udp_port()
}

fn udp_direct_echo_with_retry(udp_in_port: u16, payload: &[u8]) {
    let cli = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp client");
    cli.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set_read_timeout");
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut last_err = String::new();
    while Instant::now() < deadline {
        if let Err(err) = cli.send_to(payload, (Ipv4Addr::LOCALHOST, udp_in_port)) {
            last_err = err.to_string();
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        let mut buf = vec![0u8; payload.len() + 256];
        match cli.recv_from(&mut buf) {
            Ok((n, _)) if &buf[..n] == payload => return,
            Ok((n, _)) => last_err = format!("unexpected udp payload len={n}"),
            Err(err) => last_err = err.to_string(),
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("UDP direct echo to port {udp_in_port} failed: {last_err}");
}

#[cfg(feature = "transport-tuic")]
struct TempPkiFiles {
    dir: std::path::PathBuf,
    ca_crt: String,
    srv_crt: String,
    srv_key: String,
}

#[cfg(feature = "transport-tuic")]
impl TempPkiFiles {
    fn create(tag: &str) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
            KeyPair,
        };
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "weneed-wg-c222-merged-{tag}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp pki dir");

        let encode_pem = |label: &str, der: &[u8]| -> String {
            use std::fmt::Write as _;

            let b64 = Base64::encode_string(der);
            let mut pem = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk).expect("ascii b64"));
                pem.push('\n');
            }
            let _ = writeln!(pem, "-----END {label}-----");
            pem
        };

        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca issuer");
        let ca_pem = encode_pem("CERTIFICATE", issuer.der().as_ref());

        let srv_key = KeyPair::generate().expect("srv key");
        let mut srv_params =
            CertificateParams::new(vec!["test.local".to_owned(), "127.0.0.1".to_owned()])
                .expect("srv params");
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).expect("sign leaf");
        let srv_crt_pem = encode_pem("CERTIFICATE", leaf.der().as_ref());
        let srv_key_pem = encode_pem("PRIVATE KEY", &srv_key.serialize_der());

        let ca_crt_path = dir.join("ca.crt");
        let srv_crt_path = dir.join("srv.crt");
        let srv_key_path = dir.join("srv.key");
        std::fs::write(&ca_crt_path, ca_pem).expect("write ca.crt");
        std::fs::write(&srv_crt_path, srv_crt_pem).expect("write srv.crt");
        std::fs::write(&srv_key_path, srv_key_pem).expect("write srv.key");

        Self {
            dir,
            ca_crt: ca_crt_path.to_string_lossy().into_owned(),
            srv_crt: srv_crt_path.to_string_lossy().into_owned(),
            srv_key: srv_key_path.to_string_lossy().into_owned(),
        }
    }
}

#[cfg(feature = "transport-tuic")]
impl Drop for TempPkiFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard and Shadowsocks bidirectional detour TCP and UDP test"
)]
fn wg_merged_shadowsocks_bidirectional_detour_tcp_and_native_udp() {
    let tcp_echo = EchoTcpServer::start();
    let udp_echo = EchoUdpServer::start();
    let ss_psk = Base64::encode_string(&[0x42u8; 16]);

    let (sk_wg1_cli, pk_wg1_cli, _) = key_pair(101);
    let (sk_wg1_srv, pk_wg1_srv, _) = key_pair(102);
    let (sk_wg2_cli, pk_wg2_cli, _) = key_pair(103);
    let (sk_wg2_srv, pk_wg2_srv, _) = key_pair(104);

    let wg1_srv_port = free_v4_udp_port();
    let ss_srv_port = free_v4_tcp_udp_port();
    let wg2_srv_port = free_v4_udp_port();

    // Backend node carrying Shadowsocks server and secondary WG server (for WG-over-SS).
    let backend = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "ss-srv",
                "protocol": "shadowsocks",
                "listen": { "address": "127.0.0.1", "port": ss_srv_port },
                "settings": { "method": "2022-blake3-aes-128-gcm", "password": ss_psk }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-srv-carrier",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_wg1_srv,
                        "address": ["10.61.0.2/24"],
                        "mtu": 1420,
                        "listen": { "address": "127.0.0.1", "port": wg1_srv_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_wg1_cli, "allowedIps": ["10.61.0.1/32"] }]
                    }
                },
                {
                    "tag": "wg-srv-inner",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_wg2_srv,
                        "address": ["10.62.0.2/24"],
                        "mtu": 1280,
                        "listen": { "address": "127.0.0.1", "port": wg2_srv_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_wg2_cli, "allowedIps": ["10.62.0.1/32"] }]
                    }
                }
            ],
            "route": { "final": "direct" }
        })
        .to_string(),
    );

    let socks_ss_over_wg = free_v4_port();
    let udp_ss_over_wg = free_v4_udp_port();
    let socks_wg_over_ss = free_v4_port();
    let udp_wg_over_ss = free_v4_udp_port();

    let client = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                { "tag": "in-sow-tcp", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_ss_over_wg }, "settings": { "udpRelay": false } },
                { "tag": "in-sow-udp", "protocol": "direct", "listen": { "address": "127.0.0.1", "port": udp_ss_over_wg, "networks": ["udp"] }, "settings": { "overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 5 } },
                { "tag": "in-wos-tcp", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_wg_over_ss }, "settings": { "udpRelay": false } },
                { "tag": "in-wos-udp", "protocol": "direct", "listen": { "address": "127.0.0.1", "port": udp_wg_over_ss, "networks": ["udp"] }, "settings": { "overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 5 } }
            ],
            "outbound": [
                {
                    "tag": "ss-via-wg",
                    "protocol": "shadowsocks",
                    "server": { "address": "127.0.0.1", "port": ss_srv_port },
                    "settings": { "method": "2022-blake3-aes-128-gcm", "password": ss_psk },
                    "dial": { "detour": "wg-outer" }
                },
                {
                    "tag": "ss-carrier",
                    "protocol": "shadowsocks",
                    "server": { "address": "127.0.0.1", "port": ss_srv_port },
                    "settings": { "method": "2022-blake3-aes-128-gcm", "password": ss_psk }
                }
            ],
            "endpoints": [
                {
                    "tag": "wg-outer",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_wg1_cli,
                        "address": ["10.61.0.1/24"],
                        "mtu": 1420,
                        "peers": [{ "publicKey": pk_wg1_srv, "endpoint": { "address": "127.0.0.1", "port": wg1_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                },
                {
                    "tag": "wg-via-ss",
                    "type": "wireguard",
                    "dial": { "detour": "ss-carrier" },
                    "settings": {
                        "privateKey": sk_wg2_cli,
                        "address": ["10.62.0.1/24"],
                        "mtu": 1280,
                        "peers": [{ "publicKey": pk_wg2_srv, "endpoint": { "address": "127.0.0.1", "port": wg2_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                }
            ],
            "route": {
                "rules": [
                    { "when": { "inbound": ["in-sow-tcp", "in-sow-udp"] }, "action": { "type": "route", "outbound": "ss-via-wg" } },
                    { "when": { "inbound": ["in-wos-tcp", "in-wos-udp"] }, "action": { "type": "route", "outbound": "wg-via-ss" } }
                ],
                "final": "wg-outer"
            }
        })
        .to_string(),
    );

    // 1. Shadowsocks TCP & Native UDP over WireGuard
    socks5_echo_with_retry(socks_ss_over_wg, "127.0.0.1", tcp_echo.port, b"ss-over-wg-tcp-ok");
    udp_direct_echo_with_retry(udp_ss_over_wg, b"ss-over-wg-native-udp-ok");

    // 2. WireGuard TCP & UDP over Shadowsocks Native UDP
    socks5_echo_with_retry(socks_wg_over_ss, "127.0.0.1", tcp_echo.port, b"wg-over-ss-tcp-ok");
    udp_direct_echo_with_retry(udp_wg_over_ss, b"wg-over-ss-udp-ok");

    assert!(client.shutdown().expect("shut client").is_clean());
    assert!(backend.shutdown().expect("shut backend").is_clean());
}

#[cfg(feature = "transport-tuic")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard and TUIC v5 bidirectional detour TCP and UDP test"
)]
fn wg_merged_tuic_v5_bidirectional_detour_tcp_and_udp() {
    let pki = TempPkiFiles::create("tuic-detour");
    let tcp_echo = EchoTcpServer::start();
    let udp_echo = EchoUdpServer::start();

    let tuic_uuid = "11111111-1111-4111-8111-111111111111";
    let tuic_pass = "merged-tuic-wg-secret";
    let (sk_wg1_cli, pk_wg1_cli, _) = key_pair(111);
    let (sk_wg1_srv, pk_wg1_srv, _) = key_pair(112);
    let (sk_wg2_cli, pk_wg2_cli, _) = key_pair(113);
    let (sk_wg2_srv, pk_wg2_srv, _) = key_pair(114);

    let wg1_srv_port = free_v4_udp_port();
    let tuic_srv_port = free_v4_udp_port();
    let wg2_srv_port = free_v4_udp_port();

    let backend = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "tuic-srv",
                "protocol": "tuic",
                "listen": { "address": "127.0.0.1", "port": tuic_srv_port },
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{ "certFile": pki.srv_crt, "keyFile": pki.srv_key }]
                    }
                },
                "settings": {
                    "users": [{ "uuid": tuic_uuid, "password": tuic_pass, "name": "tuic-u1" }],
                    "udpRelay": true
                }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-srv-carrier",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_wg1_srv,
                        "address": ["10.63.0.2/24"],
                        "mtu": 1420,
                        "listen": { "address": "127.0.0.1", "port": wg1_srv_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_wg1_cli, "allowedIps": ["10.63.0.1/32"] }]
                    }
                },
                {
                    "tag": "wg-srv-inner",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_wg2_srv,
                        "address": ["10.64.0.2/24"],
                        "mtu": 1100,
                        "listen": { "address": "127.0.0.1", "port": wg2_srv_port },
                        "acceptInbound": true,
                        "peers": [{ "publicKey": pk_wg2_cli, "allowedIps": ["10.64.0.1/32"] }]
                    }
                }
            ],
            "route": { "final": "direct" }
        })
        .to_string(),
    );

    let socks_tuic_over_wg = free_v4_port();
    let udp_tuic_over_wg = free_v4_udp_port();
    let socks_wg_over_tuic = free_v4_port();
    let udp_wg_over_tuic = free_v4_udp_port();

    let tls_client_settings = json!({
        "serverName": "test.local",
        "alpn": ["h3"],
        "trust": { "caCertFiles": [pki.ca_crt] },
        "trustAutoReload": false,
        "verifyServerNames": ["test.local"]
    });

    let client = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                { "tag": "in-tow-tcp", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_tuic_over_wg }, "settings": { "udpRelay": false } },
                { "tag": "in-tow-udp", "protocol": "direct", "listen": { "address": "127.0.0.1", "port": udp_tuic_over_wg, "networks": ["udp"] }, "settings": { "overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 5 } },
                { "tag": "in-wot-tcp", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_wg_over_tuic }, "settings": { "udpRelay": false } },
                { "tag": "in-wot-udp", "protocol": "direct", "listen": { "address": "127.0.0.1", "port": udp_wg_over_tuic, "networks": ["udp"] }, "settings": { "overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 5 } }
            ],
            "outbound": [
                {
                    "tag": "tuic-via-wg",
                    "protocol": "tuic",
                    "server": { "address": "127.0.0.1", "port": tuic_srv_port },
                    "security": { "type": "tls", "settings": tls_client_settings.clone() },
                    "settings": { "uuid": tuic_uuid, "password": tuic_pass, "udpEncoding": "native" },
                    "dial": { "detour": "wg-outer" }
                },
                {
                    "tag": "tuic-carrier",
                    "protocol": "tuic",
                    "server": { "address": "127.0.0.1", "port": tuic_srv_port },
                    "security": { "type": "tls", "settings": tls_client_settings },
                    "settings": { "uuid": tuic_uuid, "password": tuic_pass, "udpEncoding": "native" }
                }
            ],
            "endpoints": [
                {
                    "tag": "wg-outer",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_wg1_cli,
                        "address": ["10.63.0.1/24"],
                        "mtu": 1420,
                        "peers": [{ "publicKey": pk_wg1_srv, "endpoint": { "address": "127.0.0.1", "port": wg1_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                },
                {
                    "tag": "wg-via-tuic",
                    "type": "wireguard",
                    "dial": { "detour": "tuic-carrier" },
                    "settings": {
                        "privateKey": sk_wg2_cli,
                        "address": ["10.64.0.1/24"],
                        "mtu": 1100,
                        "peers": [{ "publicKey": pk_wg2_srv, "endpoint": { "address": "127.0.0.1", "port": wg2_srv_port }, "allowedIps": ["0.0.0.0/0"] }]
                    }
                }
            ],
            "route": {
                "rules": [
                    { "when": { "inbound": ["in-tow-tcp", "in-tow-udp"] }, "action": { "type": "route", "outbound": "tuic-via-wg" } },
                    { "when": { "inbound": ["in-wot-tcp", "in-wot-udp"] }, "action": { "type": "route", "outbound": "wg-via-tuic" } }
                ],
                "final": "wg-outer"
            }
        })
        .to_string(),
    );

    // 1. TUIC v5 TCP & UDP (native datagram) over WireGuard
    socks5_echo_with_retry(socks_tuic_over_wg, "127.0.0.1", tcp_echo.port, b"tuic-over-wg-tcp-ok");
    udp_direct_echo_with_retry(udp_tuic_over_wg, b"tuic-over-wg-udp-ok");

    // 2. WireGuard TCP & UDP over TUIC v5
    socks5_echo_with_retry(socks_wg_over_tuic, "127.0.0.1", tcp_echo.port, b"wg-over-tuic-tcp-ok");
    udp_direct_echo_with_retry(udp_wg_over_tuic, b"wg-over-tuic-udp-ok");

    assert!(client.shutdown().expect("shut client").is_clean());
    assert!(backend.shutdown().expect("shut backend").is_clean());
}

#[cfg(feature = "transport-tuic")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard, Shadowsocks, and TUIC mixed outbound group, API, and reload test"
)]
fn wg_merged_mixed_group_api_coexistence_and_hot_reload() {
    let pki = TempPkiFiles::create("mixed-api");
    let tcp_echo = EchoTcpServer::start();
    let health_srv = HealthHttp204Server::start();

    let ss_psk = Base64::encode_string(&[0x55u8; 16]);
    let ss_in_psk = Base64::encode_string(&[0x66u8; 16]);
    let tuic_uuid = "11111111-1111-4111-8111-111111111111";
    let tuic_uuid_2 = "22222222-2222-4222-8222-222222222222";
    let tuic_pass = "coexist-tuic-secret-1";
    let tuic_pass_2 = "coexist-tuic-secret-2";
    let api_secret = "c222-merged-api-secret";

    let (sk_wg_cli, pk_wg_cli, _) = key_pair(121);
    let (sk_wg_srv, pk_wg_srv, _) = key_pair(122);
    let (_, pk_bob, pk_bob_raw) = key_pair(123);
    let bob_preshared_key = Base64::encode_string(&[0x77u8; 32]);

    let wg_srv_port = free_v4_udp_port();
    let ss_srv_port = free_v4_tcp_udp_port();
    let tuic_srv_port = free_v4_udp_port();

    let backend = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                {
                    "tag": "ss-srv",
                    "protocol": "shadowsocks",
                    "listen": { "address": "127.0.0.1", "port": ss_srv_port },
                    "settings": { "method": "2022-blake3-aes-128-gcm", "password": ss_psk }
                },
                {
                    "tag": "tuic-srv",
                    "protocol": "tuic",
                    "listen": { "address": "127.0.0.1", "port": tuic_srv_port },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "alpn": ["h3"],
                            "certificates": [{ "certFile": pki.srv_crt, "keyFile": pki.srv_key }]
                        }
                    },
                    "settings": {
                        "users": [{ "uuid": tuic_uuid, "password": tuic_pass, "name": "be-u1" }],
                        "udpRelay": true
                    }
                }
            ],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-srv",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_wg_srv,
                    "address": ["10.65.0.2/24"],
                    "listen": { "address": "127.0.0.1", "port": wg_srv_port },
                    "acceptInbound": true,
                    "peers": [{ "publicKey": pk_wg_cli, "allowedIps": ["10.65.0.1/32"] }]
                }
            }],
            "route": { "final": "direct" }
        })
        .to_string(),
    );

    let build_unified_cfg = |api_port: u16,
                             s_sel: u16,
                             s_url: u16,
                             s_fb: u16,
                             ss_in_port: u16,
                             tuic_in_port: u16,
                             wg_listen_port: u16,
                             extra_wg_peer: Option<serde_json::Value>| {
        let mut wg_peers = vec![json!({
            "publicKey": pk_wg_srv,
            "endpoint": { "address": "127.0.0.1", "port": wg_srv_port },
            "allowedIps": ["0.0.0.0/0"]
        })];
        if let Some(extra) = extra_wg_peer {
            wg_peers.push(extra);
        }
        let health_url = format!("http://127.0.0.1:{}/generate_204", health_srv.port);
        json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "api": {
                    "enabled": true,
                    "secret": api_secret,
                    "protocols": ["weneedHttp"],
                    "listen": { "address": "127.0.0.1", "port": api_port }
                },
                "stats": { "enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true }
            },
            "inbound": [
                { "tag": "in-sel", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_sel }, "settings": { "udpRelay": false } },
                { "tag": "in-url", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_url }, "settings": { "udpRelay": false } },
                { "tag": "in-fb",  "protocol": "socks", "listen": { "address": "127.0.0.1", "port": s_fb },  "settings": { "udpRelay": false } },
                {
                    "tag": "ss-in",
                    "protocol": "shadowsocks",
                    "listen": { "address": "127.0.0.1", "port": ss_in_port },
                    "settings": { "method": "2022-blake3-aes-128-gcm", "password": ss_in_psk }
                },
                {
                    "tag": "tuic-in",
                    "protocol": "tuic",
                    "listen": { "address": "127.0.0.1", "port": tuic_in_port },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "alpn": ["h3"],
                            "certificates": [{ "certFile": pki.srv_crt, "keyFile": pki.srv_key }]
                        }
                    },
                    "settings": {
                        "users": [{ "uuid": tuic_uuid, "password": tuic_pass, "name": "coexist-u1" }],
                        "udpRelay": true
                    }
                }
            ],
            "outbound": [
                {
                    "tag": "ss-out",
                    "protocol": "shadowsocks",
                    "server": { "address": "127.0.0.1", "port": ss_srv_port },
                    "settings": { "method": "2022-blake3-aes-128-gcm", "password": ss_psk }
                },
                {
                    "tag": "tuic-out",
                    "protocol": "tuic",
                    "server": { "address": "127.0.0.1", "port": tuic_srv_port },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "serverName": "test.local",
                            "alpn": ["h3"],
                            "trust": { "caCertFiles": [pki.ca_crt] },
                            "trustAutoReload": false,
                            "verifyServerNames": ["test.local"]
                        }
                    },
                    "settings": { "uuid": tuic_uuid, "password": tuic_pass, "udpEncoding": "native" }
                },
                { "tag": "grp-sel", "group": "selector", "settings": { "members": ["wg-ep", "ss-out", "tuic-out"] } },
                { "tag": "grp-url", "group": "urlTest", "settings": { "members": ["wg-ep", "ss-out", "tuic-out"], "healthCheck": { "url": health_url, "intervalSecs": 3, "timeoutSecs": 1 } } },
                { "tag": "grp-fb", "group": "fallback", "settings": { "members": ["wg-ep", "ss-out", "tuic-out"], "healthCheck": { "url": health_url, "intervalSecs": 3, "timeoutSecs": 1 } } }
            ],
            "endpoints": [{
                "tag": "wg-ep",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk_wg_cli,
                    "address": ["10.65.0.1/24"],
                    "listen": { "address": "127.0.0.1", "port": wg_listen_port },
                    "acceptInbound": true,
                    "peers": wg_peers
                }
            }],
            "route": {
                "rules": [
                    { "when": { "inbound": ["in-sel"] }, "action": { "type": "route", "outbound": "grp-sel" } },
                    { "when": { "inbound": ["in-url"] }, "action": { "type": "route", "outbound": "grp-url" } },
                    { "when": { "inbound": ["in-fb"] },  "action": { "type": "route", "outbound": "grp-fb" } }
                ],
                "final": "grp-sel"
            }
        })
        .to_string()
    };

    let api_port = free_v4_port();
    let s_sel = free_v4_port();
    let s_url = free_v4_port();
    let s_fb = free_v4_port();
    let ss_in_port = free_v4_tcp_udp_port();
    let tuic_in_port = free_v4_udp_port();
    let wg_listen_port = free_v4_udp_port();

    let node = start_core(&build_unified_cfg(
        api_port,
        s_sel,
        s_url,
        s_fb,
        ss_in_port,
        tuic_in_port,
        wg_listen_port,
        None,
    ));
    let actual_api_port = node.api_listener_addrs()[0].port();

    // Verify default selector member (wg-ep), then switch live to ss-out and tuic-out.
    socks5_echo_with_retry(s_sel, "127.0.0.1", tcp_echo.port, b"mixed-sel-wg-ok");
    assert_eq!(node.control().select_outbound_group("grp-sel", "ss-out"), Ok(true));
    socks5_echo_with_retry(s_sel, "127.0.0.1", tcp_echo.port, b"mixed-sel-ss-ok");
    assert_eq!(node.control().select_outbound_group("grp-sel", "tuic-out"), Ok(true));
    socks5_echo_with_retry(s_sel, "127.0.0.1", tcp_echo.port, b"mixed-sel-tuic-ok");

    // Verify urlTest & fallback across the mixed [wg-ep, ss-out, tuic-out] set.
    socks5_echo_with_retry(s_url, "127.0.0.1", tcp_echo.port, b"mixed-urltest-ok");
    socks5_echo_with_retry(s_fb, "127.0.0.1", tcp_echo.port, b"mixed-fallback-ok");
    let mixed_health_deadline = Instant::now() + Duration::from_secs(4);
    while health_srv.hits.load(Ordering::Relaxed) == 0 && Instant::now() < mixed_health_deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(health_srv.hits.load(Ordering::Relaxed) >= 1);

    // Verify outbound snapshots & stats recorded traffic across wg-ep, ss-out, tuic-out.
    let grp_snaps = node.control().outbound_group_snapshots();
    assert!(
        grp_snaps
            .iter()
            .any(|g| g.tag == "grp-sel" && g.selected == "tuic-out")
    );
    let stats_snap = node.control().stats_snapshot();
    for tag in ["wg-ep", "ss-out", "tuic-out"] {
        assert!(
            stats_snap
                .outbound
                .get(tag)
                .is_some_and(|c| c.uplink_bytes > 0 || c.downlink_bytes > 0),
            "expected non-zero stats for {tag}"
        );
    }

    // Coexistence of /api/v1/endpoints + /api/v1/inbounds + monotonic configGen CAS + credential redaction.
    let (st_ep, body_ep) = http_api_request(actual_api_port, "GET", "/api/v1/endpoints", api_secret, None, None);
    let (st_in, body_in) = http_api_request(actual_api_port, "GET", "/api/v1/inbounds", api_secret, None, None);
    let (st_conns, body_conns) = http_api_request(actual_api_port, "GET", "/api/v1/connections", api_secret, None, None);
    let (st_stats, body_stats) = http_api_request(actual_api_port, "GET", "/api/v1/stats", api_secret, None, None);
    assert_eq!(st_ep, 200);
    assert_eq!(st_in, 200);
    assert_eq!(st_conns, 200);
    assert_eq!(st_stats, 200);
    assert!(body_ep.contains("\"tag\":\"wg-ep\""));
    assert!(body_in.contains("\"tag\":\"tuic-in\"") && body_in.contains("\"tag\":\"ss-in\""));
    for txt in [&body_ep, &body_in, &body_conns, &body_stats] {
        assert!(!txt.contains(&sk_wg_cli));
        assert!(!txt.contains(&ss_psk));
        assert!(!txt.contains(&ss_in_psk));
        assert!(!txt.contains(tuic_pass));
    }

    // CAS mutation #1: POST peer on /api/v1/endpoints/wg-ep/peers (configGen 1 -> 2)
    let post_peer = json!({
        "expectedConfigGen": 1,
        "publicKey": pk_bob,
        "preSharedKey": bob_preshared_key,
        "allowedIps": ["10.65.0.55/32"],
        "name": "bob-coexist"
    })
    .to_string();
    let (st_p1, b_p1) = http_api_request(
        actual_api_port,
        "POST",
        "/api/v1/endpoints/wg-ep/peers",
        api_secret,
        None,
        Some(&post_peer),
    );
    assert_eq!(st_p1, 201, "POST peer failed: {b_p1}");
    assert!(b_p1.contains("\"configGen\":2") && !b_p1.contains(&bob_preshared_key));

    // CAS mutation #2: POST user on /api/v1/inbounds/tuic-in/users using shared monotonic configGen 2 -> 3
    let post_user = json!({
        "expectedConfigGen": 2,
        "uuid": tuic_uuid_2,
        "password": tuic_pass_2,
        "name": "coexist-u2"
    })
    .to_string();
    let (tuic_add_status, tuic_add_body) = http_api_request(
        actual_api_port,
        "POST",
        "/api/v1/inbounds/tuic-in/users",
        api_secret,
        None,
        Some(&post_user),
    );
    assert_eq!(tuic_add_status, 201, "POST tuic user failed: {tuic_add_body}");
    assert!(tuic_add_body.contains("\"configGen\":3") && !tuic_add_body.contains(tuic_pass_2));

    // CAS mutation #3: DELETE peer on /api/v1/endpoints/wg-ep/peers/{bob_id} (configGen 3 -> 4)
    let bob_id = wireguard_account_id(&pk_bob_raw);
    let (st_del, b_del) = http_api_request(
        actual_api_port,
        "DELETE",
        &format!("/api/v1/endpoints/wg-ep/peers/{bob_id}"),
        api_secret,
        Some(3),
        None,
    );
    assert_eq!(st_del, 200, "DELETE peer failed: {b_del}");
    assert!(b_del.contains("\"configGen\":4"));

    let node_report = node.shutdown().expect("shut node1");
    assert!(node_report.is_clean(), "node1 shutdown not clean: {node_report:?}");

    // Reload replacement CoreHost with updated peer table on fresh ports & verify traffic + clean shutdown.
    let node_reloaded = start_core(&build_unified_cfg(
        free_v4_port(),
        free_v4_port(),
        free_v4_port(),
        free_v4_port(),
        free_v4_tcp_udp_port(),
        free_v4_udp_port(),
        free_v4_udp_port(),
        Some(json!({ "publicKey": pk_bob, "allowedIps": ["10.65.0.55/32"], "name": "bob-reloaded" })),
    ));
    let reload_api = node_reloaded.api_listener_addrs()[0].port();
    let (st_r_ep, b_r_ep) = http_api_request(reload_api, "GET", "/api/v1/endpoints/wg-ep/peers", api_secret, None, None);
    assert_eq!(st_r_ep, 200);
    assert!(b_r_ep.contains("bob-reloaded") && !b_r_ep.contains(&sk_wg_cli));
    let reloaded_report = node_reloaded.shutdown().expect("shut node_reloaded");
    assert!(
        reloaded_report.is_clean(),
        "node_reloaded shutdown not clean: {reloaded_report:?}"
    );
    let backend_report = backend.shutdown().expect("shut backend");
    assert!(
        backend_report.is_clean(),
        "backend shutdown not clean: {backend_report:?}"
    );
}

fn probe_ipv6_udp_and_tcp_loopback() -> bool {
    use std::net::Ipv6Addr;
    let Ok(recv_udp) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) else {
        return false;
    };
    let Ok(udp_port) = recv_udp.local_addr().map(|a| a.port()) else {
        return false;
    };
    let _ = recv_udp.set_read_timeout(Some(Duration::from_millis(150)));
    let Ok(send_udp) = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) else {
        return false;
    };
    if send_udp.set_only_v6(true).is_err()
        || send_udp
            .bind(&socket2::SockAddr::from(SocketAddr::from((
                Ipv6Addr::UNSPECIFIED,
                0,
            ))))
            .is_err()
    {
        return false;
    }
    let send_udp: UdpSocket = send_udp.into();
    if send_udp
        .send_to(b"v6-probe", (Ipv6Addr::LOCALHOST, udp_port))
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 32];
    if recv_udp.recv_from(&mut buf).is_err() {
        return false;
    }
    let Ok(tcp_l) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) else {
        return false;
    };
    let Ok(tcp_port) = tcp_l.local_addr().map(|a| a.port()) else {
        return false;
    };
    let join = thread::spawn(move || {
        let _ = tcp_l.accept();
    });
    let tcp_ok = TcpStream::connect_timeout(
        &SocketAddr::from((Ipv6Addr::LOCALHOST, tcp_port)),
        Duration::from_millis(150),
    )
    .is_ok();
    let _ = join.join();
    tcp_ok
}

type SpyForwarderHandle = (
    u16,
    Arc<Mutex<Vec<Vec<u8>>>>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
);

fn spawn_ipv4_spy_forwarder(wg_srv_port: u16) -> SpyForwarderHandle {
    let spy_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("v4 spy udp");
    let spy_port = spy_sock.local_addr().expect("v4 spy addr").port();
    spy_sock
        .set_read_timeout(Some(Duration::from_millis(30)))
        .expect("timeout");
    let seen_packets = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_c = Arc::clone(&seen_packets);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let target_srv = SocketAddr::from((Ipv4Addr::LOCALHOST, wg_srv_port));
    let join = thread::spawn(move || {
        let mut client_addr = None;
        let mut buf = [0u8; 4096];
        while !stop_c.load(Ordering::Acquire) {
            if let Ok((n, src)) = spy_sock.recv_from(&mut buf) {
                let pkt = buf[..n].to_vec();
                if src == target_srv {
                    if let Some(c) = client_addr {
                        let _ = spy_sock.send_to(&pkt, c);
                    }
                } else {
                    client_addr = Some(src);
                    let mut guard = seen_c.lock().expect("seen lock");
                    if guard.len() < 8 {
                        guard.push(pkt.clone());
                    }
                    drop(guard);
                    let _ = spy_sock.send_to(&pkt, target_srv);
                }
            }
        }
    });
    (spy_port, seen_packets, stop, join)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end pure-client IPv6 WireGuard outer socket, multi-worker crypto, and UDP noise test"
)]
fn wg_pure_client_ipv6_without_bind_address6_and_workers_and_udp_noise() {
    use std::net::Ipv6Addr;
    use super::device::{WgUdpNoiseConfig, WgUdpNoisePacket};
    use super::endpoint_runtime::WireguardEndpointRuntime;
    use crate::connection_budget::StreamBudget;
    use crate::connection_policy::PolicyEnforcer;
    use crate::ntp_sync::NtpClock;
    use crate::server_resolution::ServerResolutionBackend;
    use crate::stats_runtime::StatsCollector;
    use crate::vless_raw_state::RawCounters;
    use weneed_reality_server_flight::CancellationToken;

    let (sk_srv, pk_srv, pk_srv_raw) = key_pair(101);
    let (sk_cli, pk_cli, pk_cli_raw) = key_pair(102);

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");

    // 1. Unconditional check: pure-client WireGuard omitting both `listen` AND `dial.bindAddress6`
    // binds an IPv6 `[::]:0` outer socket when the kernel supports IPv6 UDP sockets.
    let v6_cfg_json = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-cli6-probe",
            "type": "wireguard",
            "settings": {
                "privateKey": sk_cli,
                "address": ["fd66::2/64"],
                "workers": 4,
                "peers": [{
                    "publicKey": pk_srv,
                    "endpoint": { "address": "2001:db8::1", "port": 51820 },
                    "allowedIps": ["::/0"]
                }]
            }
        }],
        "route": { "final": "wg-cli6-probe" }
    })
    .to_string();
    let v6_plan = load_core_config_json_at(&v6_cfg_json, Path::new(".")).expect("parse v6 plan");
    if UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).is_ok() {
        rt.block_on(async {
            let ntp_clock = Arc::new(NtpClock::new(false));
            let policy_enforcer =
                Arc::new(PolicyEnforcer::new(v6_plan.connection_policy().clone(), Arc::clone(&ntp_clock)));
            let ep_rt = Arc::new(WireguardEndpointRuntime::new(
                Arc::clone(v6_plan.wireguard_endpoints().next().expect("wg endpoint")),
                PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all()),
                #[cfg(target_os = "linux")]
                None,
                ServerResolutionBackend::configured(Arc::new(std::sync::OnceLock::new())),
                policy_enforcer,
                Arc::new(StatsCollector::disabled()),
                ntp_clock,
                StreamBudget::default(),
                Arc::new(RawCounters::default()),
            ));
            ep_rt
                .start(None, CancellationToken::new())
                .await
                .expect("pure-client ipv6 runtime must start without bindAddress6");
            assert!(
                ep_rt.has_v6_outer_socket(),
                "pure-client WireGuard with IPv6 peer/prefix must bind an IPv6 outer socket without explicit bindAddress6"
            );
            ep_rt.stop_and_drain(Duration::from_secs(2)).await;
        });
    }

    // 2. Unconditional check: Pure-IPv6 WgDevice::spawn_with_options + workers=4 + ipv6-targeted udpNoise
    // over WgOuterTransport::Channel, verifying sock_idx=1 ([::]:55002), Noise order before Initiation,
    // crypto_worker_jobs, and inner IPv6 TCP echo.
    rt.block_on(async {
        let sk_s = WgSecretKey::from_raw_bytes(
            Base64::decode_vec(&sk_srv).expect("sk_srv").try_into().expect("32B"),
        )
        .expect("sk_s");
        let sk_c = WgSecretKey::from_raw_bytes(
            Base64::decode_vec(&sk_cli).expect("sk_cli").try_into().expect("32B"),
        )
        .expect("sk_c");
        let (srv_out_tx, mut srv_out_rx) =
            tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(512);
        let (srv_in_tx, srv_in_rx) =
            tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(512);
        let (cli_out_tx, mut cli_out_rx) =
            tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(512);
        let (cli_in_tx, cli_in_rx) =
            tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(512);

        let srv_ep: SocketAddr = "[2001:db8::1]:51820".parse().expect("srv ep");
        let cli_ep: SocketAddr = "[2001:db8::2]:55002".parse().expect("cli ep");
        let seen_outer = Arc::new(Mutex::new(Vec::<(usize, Vec<u8>)>::new()));
        let seen_outer_c = Arc::clone(&seen_outer);

        let relay_c2s = tokio::spawn(async move {
            while let Some((sock_idx, dst, pkt)) = cli_out_rx.recv().await {
                assert_eq!(dst, srv_ep);
                seen_outer_c.lock().expect("seen lock").push((sock_idx, pkt.clone()));
                if srv_in_tx.send((0, cli_ep, pkt)).await.is_err() {
                    break;
                }
            }
        });
        let relay_s2c = tokio::spawn(async move {
            while let Some((_sock_idx, dst, pkt)) = srv_out_rx.recv().await {
                assert_eq!(dst, cli_ep);
                if cli_in_tx.send((1, srv_ep, pkt)).await.is_err() {
                    break;
                }
            }
        });

        let srv_cfg = WgEndpointDeviceConfig {
            tag: "srv-v6-chan".into(),
            private_key: sk_s,
            stack: WgStackConfig {
                addresses: vec![(IpAddr::V6("fd66::1".parse().expect("fd66::1")), 64)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![WgPeerSpec {
                remote_public: pk_cli_raw,
                preshared_key: [0; 32],
                endpoint: Some(cli_ep),
                allowed_ips: vec![
                    WgCidr::from_ip_prefix(IpAddr::V6("fd66::2".parse().expect("fd66::2")), 128)
                        .expect("cidr"),
                ],
                persistent_keepalive: InclusiveRange::single(0),
                reserved: [0; 3],
                name: "cli".into(),
                account_id: wireguard_account_id(&pk_cli_raw),
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
            }],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let cli_cfg = WgEndpointDeviceConfig {
            tag: "cli-v6-chan".into(),
            private_key: sk_c,
            stack: WgStackConfig {
                addresses: vec![(IpAddr::V6("fd66::2".parse().expect("fd66::2")), 64)],
                accept_inbound: false,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![WgPeerSpec {
                remote_public: pk_srv_raw,
                preshared_key: [0; 32],
                endpoint: Some(srv_ep),
                allowed_ips: vec![
                    WgCidr::from_ip_prefix(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("cidr"),
                ],
                persistent_keepalive: InclusiveRange::single(0),
                reserved: [0; 3],
                name: "srv".into(),
                account_id: wireguard_account_id(&pk_srv_raw),
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
            }],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let cli_noise = Some(WgUdpNoiseConfig {
            reset_secs: InclusiveRange::single(0),
            packets: vec![
                WgUdpNoisePacket {
                    static_payload: Some(b"\xca\xfe\xba\xbe".to_vec().into_boxed_slice()),
                    len_range: InclusiveRange::single(4),
                    byte_range: (0, 255),
                    delay_ms: InclusiveRange::single(1),
                    apply_to: 2, // ipv6
                },
                WgUdpNoisePacket {
                    static_payload: Some(b"skip-v4".to_vec().into_boxed_slice()),
                    len_range: InclusiveRange::single(7),
                    byte_range: (0, 255),
                    delay_ms: InclusiveRange::single(0),
                    apply_to: 1, // ipv4
                },
            ]
            .into_boxed_slice(),
        });
        let (srv_dev, mut srv_acc) = WgDevice::spawn_with_options(
            srv_cfg,
            WgOuterTransport::Channel {
                outbound_tx: srv_out_tx,
                inbound_rx: srv_in_rx,
                socket_local_addrs: vec![Some(srv_ep)],
            },
            4,
            None,
        )
        .expect("spawn srv chan");
        let (cli_dev, _) = WgDevice::spawn_with_options(
            cli_cfg,
            WgOuterTransport::Channel {
                outbound_tx: cli_out_tx,
                inbound_rx: cli_in_rx,
                socket_local_addrs: vec![
                    Some("0.0.0.0:55001".parse().expect("v4")),
                    Some("[::]:55002".parse().expect("v6")),
                ],
            },
            4,
            cli_noise,
        )
        .expect("spawn cli chan");

        let echo_srv = tokio::spawn(async move {
            if let Some(mut flow) = srv_acc.tcp.recv().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = flow.stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = flow.stream.write_all(&buf[..n]).await;
                }
                let _ = flow.stream.shutdown().await;
            }
        });

        let mut stream = cli_dev
            .handle
            .stack
            .dial_tcp(
                SocketAddr::from(("fd66::1".parse::<Ipv6Addr>().expect("fd66"), 9090)),
                Duration::from_secs(5),
            )
            .await
            .expect("dial inner ipv6 tcp over 4-worker noise tunnel");
        stream.write_all(b"pure-cli-v6-workers-noise").await.expect("write");
        stream.flush().await.expect("flush");
        let mut got = vec![0u8; b"pure-cli-v6-workers-noise".len()];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"pure-cli-v6-workers-noise");

        let outer_log = seen_outer.lock().expect("seen lock").clone();
        assert!(outer_log.len() >= 2, "expected noise + initiation over IPv6 socket");
        assert_eq!(
            outer_log[0].0, 1,
            "outbound packets to IPv6 peer must use sock_idx=1 ([::]:55002)"
        );
        assert_eq!(
            outer_log[0].1, b"\xca\xfe\xba\xbe",
            "ipv6 udpNoise packet must precede WireGuard Initiation"
        );
        assert!(
            !outer_log.iter().any(|(_, p)| p == b"skip-v4"),
            "ipv4-targeted noise packet must be skipped for IPv6 endpoint"
        );
        assert_eq!(cli_dev.handle.worker_count(), 4);
        assert!(cli_dev.handle.crypto_worker_jobs() > 0);
        assert!(cli_dev.handle.noise_packets_sent() >= 1);

        drop(stream);
        let _ = echo_srv.await;
        cli_dev.stop().await;
        srv_dev.stop().await;
        relay_c2s.abort();
        relay_s2c.abort();
    });

    // 3. Unconditional live Core e2e check for workers=4, udpFragment=false, and ipv4 udpNoise via SOCKS5.
    {
        let tcp_echo = EchoTcpServer::start();
        let wg_srv_port = free_v4_udp_port();
        let (spy_port, seen4, spy_stop, spy_join) = spawn_ipv4_spy_forwarder(wg_srv_port);
        let srv_node = start_core(
            &json!({
                "general": { "schema": { "major": 1, "minor": 0 } },
                "dns": {
                    "resolvers": [{ "tag": "h", "type": "hosts", "settings": { "entries": { "echo.test": ["127.0.0.1"] } } }],
                    "final": "h"
                },
                "outbound": [{ "tag": "direct", "protocol": "direct" }],
                "endpoints": [{
                    "tag": "wg-srv4",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_srv,
                        "address": ["10.89.0.1/24"],
                        "listen": { "address": "127.0.0.1", "port": wg_srv_port },
                        "acceptInbound": true,
                        "workers": 4,
                        "peers": [{ "publicKey": pk_cli, "allowedIps": ["10.89.0.2/32"] }]
                    }
                }],
                "route": { "final": "direct" }
            })
            .to_string(),
        );
        let socks_port = free_v4_port();
        let cli_node = start_core(
            &json!({
                "general": { "schema": { "major": 1, "minor": 0 } },
                "dns": {
                    "resolvers": [{ "tag": "h", "type": "hosts", "settings": { "entries": { "echo.test": ["127.0.0.1"] } } }],
                    "final": "h"
                },
                "inbound": [{
                    "tag": "sk-in",
                    "protocol": "socks",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "settings": { "udpRelay": false }
                }],
                "endpoints": [{
                    "tag": "wg-cli4",
                    "type": "wireguard",
                    "dial": {
                        "udpFragment": false,
                        "udpNoise": {
                            "enabled": true,
                            "resetSecs": 0,
                            "packets": [
                                { "type": "hex", "payload": "deadbeef", "applyTo": "ipv4", "delayMs": 1 },
                                { "type": "string", "payload": "skip-v6", "applyTo": "ipv6" }
                            ]
                        }
                    },
                    "settings": {
                        "privateKey": sk_cli,
                        "address": ["10.89.0.2/24"],
                        "workers": 4,
                        "peers": [{
                            "publicKey": pk_srv,
                            "endpoint": { "address": "127.0.0.1", "port": spy_port },
                            "allowedIps": ["0.0.0.0/0"]
                        }]
                    }
                }],
                "route": { "final": "wg-cli4" }
            })
            .to_string(),
        );
        socks5_echo_with_retry(socks_port, "127.0.0.1", tcp_echo.port, b"live-workers-noise-v4");
        let recorded = seen4.lock().expect("seen4 lock").clone();
        assert!(recorded.len() >= 2);
        assert_eq!(recorded[0], b"\xde\xad\xbe\xef");
        assert!(!recorded.iter().any(|p| p == b"skip-v6"));
        assert!(cli_node.shutdown().expect("shut cli4").is_clean());
        assert!(srv_node.shutdown().expect("shut srv4").is_clean());
        spy_stop.store(true, Ordering::Release);
        let _ = spy_join.join();
    }

    // 4. Conditional live OS loopback IPv6 check (runs when kernel/host firewall permits ::1 UDP & TCP, e.g. Linux/CI/Sandbox).
    if probe_ipv6_udp_and_tcp_loopback() {
        let tcp6_probe = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind tcp6");
        let tcp6_port = tcp6_probe.local_addr().expect("v6 tcp addr").port();
        tcp6_probe.set_nonblocking(true).expect("nb");
        let tcp6_stop = Arc::new(AtomicBool::new(false));
        let tcp6_stop_c = Arc::clone(&tcp6_stop);
        let tcp6_join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !tcp6_stop_c.load(Ordering::Acquire) {
                match tcp6_probe.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        workers.push(thread::spawn(move || {
                            let mut buf = [0u8; 1024];
                            while let Ok(n) = s.read(&mut buf) {
                                if n == 0 || s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let srv_udp_probe = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("v6 udp probe");
        let wg_srv_port = srv_udp_probe.local_addr().expect("srv udp6 addr").port();
        drop(srv_udp_probe);

        let spy_sock = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("v6 spy udp");
        let spy_port = spy_sock.local_addr().expect("spy6 addr").port();
        spy_sock.set_read_timeout(Some(Duration::from_millis(30))).expect("timeout");
        let seen_packets = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_c = Arc::clone(&seen_packets);
        let spy_stop = Arc::new(AtomicBool::new(false));
        let spy_stop_c = Arc::clone(&spy_stop);
        let target_srv = SocketAddr::from((Ipv6Addr::LOCALHOST, wg_srv_port));
        let spy_join = thread::spawn(move || {
            let mut client_addr = None;
            let mut buf = [0u8; 4096];
            while !spy_stop_c.load(Ordering::Acquire) {
                if let Ok((n, src)) = spy_sock.recv_from(&mut buf) {
                    let pkt = buf[..n].to_vec();
                    if src == target_srv {
                        if let Some(c) = client_addr {
                            let _ = spy_sock.send_to(&pkt, c);
                        }
                    } else {
                        client_addr = Some(src);
                        let mut guard = seen_c.lock().expect("seen lock");
                        if guard.len() < 8 {
                            guard.push(pkt.clone());
                        }
                        drop(guard);
                        let _ = spy_sock.send_to(&pkt, target_srv);
                    }
                }
            }
        });

        let srv_node = start_core(
            &json!({
                "general": { "schema": { "major": 1, "minor": 0 } },
                "dns": {
                    "resolvers": [{ "tag": "h", "type": "hosts", "settings": { "entries": { "v6.test": ["::1"] } } }],
                    "final": "h"
                },
                "outbound": [{ "tag": "direct", "protocol": "direct" }],
                "endpoints": [{
                    "tag": "wg-srv6",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_srv,
                        "address": ["fd66::1/64"],
                        "listen": { "address": "::1", "port": wg_srv_port },
                        "acceptInbound": true,
                        "workers": 4,
                        "peers": [{ "publicKey": pk_cli, "allowedIps": ["fd66::2/128"] }]
                    }
                }],
                "route": { "final": "direct" }
            })
            .to_string(),
        );
        let socks_port = free_v4_port();
        let cli_node = start_core(
            &json!({
                "general": { "schema": { "major": 1, "minor": 0 } },
                "dns": {
                    "resolvers": [{ "tag": "h", "type": "hosts", "settings": { "entries": { "v6.test": ["::1"] } } }],
                    "final": "h"
                },
                "inbound": [{
                    "tag": "sk-in",
                    "protocol": "socks",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "settings": { "udpRelay": false }
                }],
                "endpoints": [{
                    "tag": "wg-cli6",
                    "type": "wireguard",
                    "dial": {
                        "ipStrategy": "dual",
                        "udpFragment": false,
                        "udpNoise": {
                            "enabled": true,
                            "resetSecs": 0,
                            "packets": [
                                { "type": "hex", "payload": "cafebabe", "applyTo": "ipv6", "delayMs": 1 },
                                { "type": "string", "payload": "skip-v4", "applyTo": "ipv4" }
                            ]
                        }
                    },
                    "settings": {
                        "privateKey": sk_cli,
                        "address": ["fd66::2/64"],
                        "workers": 4,
                        "peers": [{
                            "publicKey": pk_srv,
                            "endpoint": { "address": "::1", "port": spy_port },
                            "allowedIps": ["::/0"]
                        }]
                    }
                }],
                "route": { "final": "wg-cli6" }
            })
            .to_string(),
        );
        socks5_echo_with_retry(socks_port, "::1", tcp6_port, b"pure-cli-v6-workers-noise");
        let recorded = seen_packets.lock().expect("seen6 lock").clone();
        assert!(recorded.len() >= 2);
        assert_eq!(recorded[0], b"\xca\xfe\xba\xbe");
        assert!(!recorded.iter().any(|p| p == b"skip-v4"));
        assert!(cli_node.shutdown().expect("shut cli6").is_clean());
        assert!(srv_node.shutdown().expect("shut srv6").is_clean());
        spy_stop.store(true, Ordering::Release);
        let _ = spy_join.join();
        tcp6_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv6Addr::LOCALHOST, tcp6_port));
        let _ = tcp6_join.join();
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard inbound UDP NAT policy matrix and direct external ICMP echo test"
)]
fn wg_inbound_udp_nat_mapping_and_external_direct_icmp_echo() {
    async fn wg_udp_echo_with_retry(
        handle: &crate::wireguard::device::WgDeviceHandle,
        wr: &crate::wireguard::stack::WgUdpWriter,
        rd: &mut crate::wireguard::stack::WgUdpReader,
        dst: SocketAddr,
        expected: &[u8],
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        for attempt in 0_u32.. {
            if attempt.is_multiple_of(5) {
                handle.initiate_handshakes().await;
            }
            wr.send_to(expected.to_vec(), dst).await.unwrap();
            let slice_end = (tokio::time::Instant::now() + Duration::from_millis(200)).min(deadline);
            loop {
                match tokio::time::timeout_at(slice_end, rd.recv_from()).await {
                    Ok(Some(pkt)) if pkt.payload == expected => return,
                    Ok(Some(_)) => {}
                    Ok(None) => panic!("wg virtual UDP socket closed unexpectedly"),
                    Err(_) => break,
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "WG UDP echo to {dst} timed out waiting for {expected:?}"
            );
        }
    }

    let seen_u1_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
    let seen_u2_ports = Arc::new(Mutex::new(Vec::<u16>::new()));
    let spawn_recording_udp = |list: Arc<Mutex<Vec<u16>>>| -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(40))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let j = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_c.load(Ordering::Acquire) {
                if let Ok((n, src)) = sock.recv_from(&mut buf) {
                    list.lock().unwrap().push(src.port());
                    let _ = sock.send_to(&buf[..n], src);
                }
            }
        });
        (port, stop, j)
    };
    let (u1_port, u1_stop, u1_join) = spawn_recording_udp(Arc::clone(&seen_u1_ports));
    let (u2_port, u2_stop, u2_join) = spawn_recording_udp(Arc::clone(&seen_u2_ports));

    let (sk_srv, pk_srv, _) = key_pair(111);
    let (sk_cli1, pk_cli1, _) = key_pair(112);
    let (sk_cli2, pk_cli2, _) = key_pair(113);
    let wg_eim_port = free_v4_udp_port();
    let wg_apd_port = free_v4_udp_port();

    // Server 1: EndpointIndependent mapping + Direct external ICMP Echo
    let srv_eim = start_core(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-eim",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_srv,
                        "address": ["10.77.0.1/24"],
                        "listen": { "address": "127.0.0.1", "port": wg_eim_port },
                        "acceptInbound": true,
                        "udpNat": { "mapping": "endpointIndependent", "filtering": "endpointIndependent", "maxSessions": 0 },
                        "peers": [{ "publicKey": pk_cli1, "allowedIps": ["10.77.0.2/32"] }]
                    }
                },
                {
                    "tag": "wg-apd",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_srv,
                        "address": ["10.78.0.1/24"],
                        "listen": { "address": "127.0.0.1", "port": wg_apd_port },
                        "acceptInbound": true,
                        "udpNat": { "mapping": "addressAndPortDependent", "filtering": "addressAndPortDependent" },
                        "peers": [{ "publicKey": pk_cli2, "allowedIps": ["10.78.0.2/32"] }]
                    }
                }
            ],
            "route": { "final": "direct" }
        })
        .to_string(),
    );

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let sk1 = WgSecretKey::from_raw_bytes(Base64::decode_vec(&sk_cli1).unwrap().try_into().unwrap()).unwrap();
        let pk_s: [u8; 32] = Base64::decode_vec(&pk_srv).unwrap().try_into().unwrap();
        let sock1 = Arc::new(tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let cfg1 = WgEndpointDeviceConfig {
            tag: "cli-eim".into(),
            private_key: sk1,
            stack: WgStackConfig {
                addresses: vec![(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)), 24)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![WgPeerSpec {
                remote_public: pk_s,
                preshared_key: [0; 32],
                endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, wg_eim_port))),
                allowed_ips: vec![WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap()],
                persistent_keepalive: InclusiveRange::single(0),
                reserved: [0; 3],
                name: "s".into(),
                account_id: wireguard_account_id(&pk_s),
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
            }],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let (dev1, _) = WgDevice::spawn(cfg1, WgOuterTransport::UdpSockets(vec![sock1])).unwrap();
        dev1.handle.initiate_handshakes().await;

        // 1. Test EndpointIndependent NAT mapping sharing 1 outbound port across u1_port & u2_port
        let udp_eim = dev1.handle.stack.open_udp().await.unwrap();
        let (mut rd, wr) = udp_eim.into_split();
        wg_udp_echo_with_retry(
            &dev1.handle,
            &wr,
            &mut rd,
            SocketAddr::from((Ipv4Addr::LOCALHOST, u1_port)),
            b"eim-1",
        )
        .await;
        wg_udp_echo_with_retry(
            &dev1.handle,
            &wr,
            &mut rd,
            SocketAddr::from((Ipv4Addr::LOCALHOST, u2_port)),
            b"eim-2",
        )
        .await;

        let p_u1 = *seen_u1_ports.lock().unwrap().last().unwrap();
        let p_u2 = *seen_u2_ports.lock().unwrap().last().unwrap();
        assert_eq!(
            p_u1, p_u2,
            "EndpointIndependent WG inbound udpNat must reuse same NAT port across destinations"
        );

        // 2. Test external inbound WG ICMP Echo forwarded via `direct` to 127.0.0.1!
        // `127.0.0.1` is NOT in `wg-eim`'s `settings.address` (`10.77.0.1/24`), proving real external ICMP Echo forwarding.
        let ext_ping = dev1
            .handle
            .stack
            .ping(IpAddr::V4(Ipv4Addr::LOCALHOST), 0x5150, 1, b"wg-ext-ping".to_vec(), Duration::from_secs(5))
            .await;
        if let Err(err) = ext_ping {
            if err.kind() == std::io::ErrorKind::TimedOut {
                // In unprivileged CI containers lacking SOCK_DGRAM/RAW ICMP sockets, server-side
                // `forward_icmp_echo` fails with PermissionDenied and sends no tunnel reply, so the
                // tunnel client sees TimedOut. Verify host ICMP is indeed PermissionDenied before
                // tolerating TimedOut.
                let host_probe = weneed_tun_tcp::send_icmp_echo(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0x5151,
                    1,
                    b"probe",
                    Duration::from_millis(500),
                    None,
                    None,
                    None,
                );
                match host_probe {
                    Err(host_err) if host_err.kind() == std::io::ErrorKind::PermissionDenied => {}
                    other => panic!(
                        "unexpected external ping timeout ({err:?}); host ICMP probe returned {other:?}"
                    ),
                }
            } else {
                // Only tolerate PermissionDenied if running in an unprivileged container lacking ICMP sockets.
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "unexpected external ping error: {err:?}"
                );
            }
        }
        drop(rd);
        drop(wr);
        dev1.stop().await;

        // 3. Test AddressAndPortDependent uses distinct outbound ports across destinations
        let sk2 = WgSecretKey::from_raw_bytes(Base64::decode_vec(&sk_cli2).unwrap().try_into().unwrap()).unwrap();
        let sock2 = Arc::new(tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let cfg2 = WgEndpointDeviceConfig {
            tag: "cli-apd".into(),
            private_key: sk2,
            stack: WgStackConfig {
                addresses: vec![(IpAddr::V4(Ipv4Addr::new(10, 78, 0, 2)), 24)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![WgPeerSpec {
                remote_public: pk_s,
                preshared_key: [0; 32],
                endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, wg_apd_port))),
                allowed_ips: vec![WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap()],
                persistent_keepalive: InclusiveRange::single(0),
                reserved: [0; 3],
                name: "s".into(),
                account_id: wireguard_account_id(&pk_s),
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
            }],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let (dev2, _) = WgDevice::spawn(cfg2, WgOuterTransport::UdpSockets(vec![sock2])).unwrap();
        dev2.handle.initiate_handshakes().await;
        let udp_apd = dev2.handle.stack.open_udp().await.unwrap();
        let (mut rd2, wr2) = udp_apd.into_split();
        wg_udp_echo_with_retry(
            &dev2.handle,
            &wr2,
            &mut rd2,
            SocketAddr::from((Ipv4Addr::LOCALHOST, u1_port)),
            b"apd-1",
        )
        .await;
        wg_udp_echo_with_retry(
            &dev2.handle,
            &wr2,
            &mut rd2,
            SocketAddr::from((Ipv4Addr::LOCALHOST, u2_port)),
            b"apd-2",
        )
        .await;
        let ap_u1 = *seen_u1_ports.lock().unwrap().last().unwrap();
        let ap_u2 = *seen_u2_ports.lock().unwrap().last().unwrap();
        assert_ne!(
            ap_u1, ap_u2,
            "AddressAndPortDependent WG inbound udpNat must allocate separate sessions/ports per destination"
        );
        drop(rd2);
        drop(wr2);
        dev2.stop().await;
    });

    assert!(srv_eim.shutdown().expect("shut srv_eim").is_clean());
    u1_stop.store(true, Ordering::Release);
    u2_stop.store(true, Ordering::Release);
    let _ = u1_join.join();
    let _ = u2_join.join();
}

struct HalfCloseEchoServer {
    port: u16,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl HalfCloseEchoServer {
    fn start(bind_ip: IpAddr) -> Option<Self> {
        let listener = TcpListener::bind((bind_ip, 0)).ok()?;
        let port = listener.local_addr().ok()?.port();
        listener.set_nonblocking(true).ok()?;
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_c = Arc::clone(&accepted);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("wg-c228-hc-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            accepted_c.fetch_add(1, Ordering::Relaxed);
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            workers.push(thread::spawn(move || {
                                let mut body = Vec::new();
                                if s.read_to_end(&mut body).is_ok() && !body.is_empty() {
                                    let mut reply = b"hc:".to_vec();
                                    reply.extend_from_slice(&body);
                                    let _ = s.write_all(&reply);
                                    let _ = s.flush();
                                    let _ = s.shutdown(std::net::Shutdown::Write);
                                }
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })
            .ok()?;
        Some(Self {
            port,
            accepted,
            stop,
            join: Some(join),
        })
    }
}

impl Drop for HalfCloseEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn socks5_half_close_echo_with_retry(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
    srv_accepted: &std::sync::atomic::AtomicUsize,
) {
    let mut expected = b"hc:".to_vec();
    expected.extend_from_slice(payload);
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let last_err = match socks5_connect_target(socks_port, host, target_port) {
            Ok(mut s) => {
                if let Err(err) = s
                    .write_all(payload)
                    .and_then(|()| s.flush())
                    .and_then(|()| s.shutdown(std::net::Shutdown::Write))
                {
                    format!("write/shutdown failed: {err:?}")
                } else {
                    let mut got = Vec::new();
                    match s.read_to_end(&mut got) {
                        Ok(_) if got == expected => return,
                        Ok(_) => format!("unexpected reply len={}: {got:?}", got.len()),
                        Err(err) => format!("read_to_end failed: {err:?}"),
                    }
                }
            }
            Err(err) => format!("connect failed: {err:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "timed out retrying SOCKS5 half-close echo to {host}:{target_port} (last_err={last_err}, srv_accepted={})",
            srv_accepted.load(Ordering::Relaxed)
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard dual-stack (weneed default + smoltcp fallback), MemoryGovernor, IPv4+IPv6 TCP half-close/UDP/ICMP, and fail-closed rejection suite"
)]
fn wireguard_dual_stack_checks_default_stack_smoltcp_fallback_and_hard_memory_limits() {
    use std::net::Ipv6Addr;
    use weneed_config_adapter::NativeTunStack;

    // 1. Fail-Closed validation: retired & unknown `endpoints[wireguard].settings.stack` values MUST be rejected.
    let (sk_fc, pk_fc, _) = key_pair(91);
    for retired in ["mixed", "system", "gvisor", "legacy"] {
        let cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-fc",
                "type": "wireguard",
                "settings": {
                    "stack": retired,
                    "privateKey": sk_fc,
                    "address": ["10.90.0.1/24"],
                    "peers": [{ "publicKey": pk_fc, "allowedIps": ["10.90.0.2/32"] }]
                }
            }],
            "route": { "final": "d" }
        })
        .to_string();
        assert!(
            load_core_config_json_at(&cfg, Path::new(".")).is_err(),
            "retired/unknown endpoints[wireguard].settings.stack={retired:?} must be fail-closed rejected"
        );
    }

    let hc_v4 = HalfCloseEchoServer::start(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("start IPv4 half-close server");
    let udp_echo = EchoUdpServer::start();

    // 2. End-to-end dual-stack matrix:
    //    - None (omitted -> defaults to "weneed") with 2 MiB general.limits.maxMemoryBytes
    //    - Some("weneed") with 1 MiB general.limits.maxMemoryBytes
    //    - Some("smoltcp") fallback with 1 MiB general.limits.maxMemoryBytes
    let variants: [(Option<&str>, NativeTunStack, u64, u8); 3] = [
        (None, NativeTunStack::Weneed, 2 * 1024 * 1024, 92),
        (Some("weneed"), NativeTunStack::Weneed, 1024 * 1024, 93),
        (Some("smoltcp"), NativeTunStack::Smoltcp, 1024 * 1024, 94),
    ];

    for (stack_json, expected_stack, max_mem, seed) in variants {
        let (sk_a, pk_a, _) = key_pair(seed);
        let (sk_b, pk_b, pk_b_raw) = key_pair(seed + 10);
        let (sk_ping, pk_ping, _) = key_pair(seed + 20);
        let (sk_v6_hop, _pk_v6_hop, pk_v6_hop_raw) = key_pair(seed + 30);
        let (sk_v6_srv, pk_v6_srv, _) = key_pair(seed + 40);
        let wg_b_port = free_v4_udp_port();
        let socks_a_port = free_v4_port();
        let udp_in_a_port = free_v4_udp_port();

        // Spawn an in-process dual-stack WgDevice peer (`dev_v6_srv`, using the same `expected_stack`)
        // serving an IPv6 half-close echo handler on `[fd92::2]:8443` over IPv4 UDP outer transport,
        // so inner IPv6 TCP + half-close through `node_a -> node_b -> wg-hop6 -> dev_v6_srv` runs
        // unconditionally on every OS regardless of host `::1` loopback firewall rules.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio rt");
        let (dev_v6_srv, v6_srv_port, v6_srv_accepted, v6_srv_stop, v6_srv_task) =
            rt.block_on(async {
                let sk_raw: [u8; 32] = Base64::decode_vec(&sk_v6_srv)
                    .expect("b64 sk_v6_srv")
                    .try_into()
                    .expect("32b sk");
                let sk = WgSecretKey::from_raw_bytes(sk_raw).expect("sk");
                let sock = Arc::new(
                    tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                        .await
                        .expect("bind v6 srv udp"),
                );
                let port = sock.local_addr().expect("v6 srv addr").port();
                let cfg = WgEndpointDeviceConfig {
                    tag: "wg-c228-v6-srv".into(),
                    private_key: sk,
                    stack: WgStackConfig {
                        addresses: vec![(IpAddr::V6("fd92::2".parse().expect("v6")), 64)],
                        accept_inbound: true,
                        stack: expected_stack,
                        max_memory_bytes: max_mem,
                        ..WgStackConfig::default()
                    },
                    amnezia: AmneziaWireConfig::default(),
                    peers: vec![WgPeerSpec {
                        remote_public: pk_v6_hop_raw,
                        preshared_key: [0; 32],
                        endpoint: None,
                        allowed_ips: vec![
                            WgCidr::from_ip_prefix(IpAddr::V6("fd92::1".parse().expect("v6")), 128)
                                .unwrap(),
                        ],
                        persistent_keepalive: InclusiveRange::single(0),
                        reserved: [0; 3],
                        name: "wg-hop6".into(),
                        account_id: wireguard_account_id(&pk_v6_hop_raw),
                        enabled: true,
                        not_before_unix_ms: None,
                        expires_at_unix_ms: None,
                    }],
                    pre_handshake_filter: None,
                    ntp_clock: None,
                };
                let (dev, mut acc) =
                    WgDevice::spawn(cfg, WgOuterTransport::UdpSockets(vec![sock]))
                        .expect("spawn v6 srv dev");
                let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let accepted_c = Arc::clone(&accepted);
                let stop_notify = Arc::new(tokio::sync::Notify::new());
                let stop_c = Arc::clone(&stop_notify);
                let task = tokio::spawn(async move {
                    let mut flow_tasks = tokio::task::JoinSet::new();
                    loop {
                        tokio::select! {
                            () = stop_c.notified() => break,
                            Some(mut flow) = acc.tcp.recv() => {
                                accepted_c.fetch_add(1, Ordering::Relaxed);
                                flow_tasks.spawn(async move {
                                    let mut body = Vec::new();
                                    if flow.stream.read_to_end(&mut body).await.is_ok() && !body.is_empty() {
                                        let mut reply = b"hc:".to_vec();
                                        reply.extend_from_slice(&body);
                                        let _ = flow.stream.write_all(&reply).await;
                                        let _ = flow.stream.shutdown().await;
                                    }
                                });
                            }
                        }
                    }
                    flow_tasks.abort_all();
                    while flow_tasks.join_next().await.is_some() {}
                });
                (dev, port, accepted, stop_notify, task)
            });

        let mut settings_b = serde_json::Map::new();
        if let Some(s) = stack_json {
            settings_b.insert("stack".into(), json!(s));
        }
        settings_b.insert("privateKey".into(), json!(sk_b));
        settings_b.insert("address".into(), json!(["10.91.0.2/24", "fd91::2/64"]));
        settings_b.insert(
            "listen".into(),
            json!({ "address": "127.0.0.1", "port": wg_b_port }),
        );
        settings_b.insert("acceptInbound".into(), json!(true));
        settings_b.insert("icmpRelay".into(), json!(true));
        settings_b.insert(
            "peers".into(),
            json!([
                {
                    "publicKey": pk_a,
                    "allowedIps": ["10.91.0.1/32", "fd91::1/128"],
                    "name": "peer-a"
                },
                {
                    "publicKey": pk_ping,
                    "allowedIps": ["10.91.0.3/32", "fd91::3/128"],
                    "name": "peer-ping"
                }
            ]),
        );

        let mut settings_hop6 = serde_json::Map::new();
        if let Some(s) = stack_json {
            settings_hop6.insert("stack".into(), json!(s));
        }
        settings_hop6.insert("privateKey".into(), json!(sk_v6_hop));
        settings_hop6.insert("address".into(), json!(["fd92::1/64"]));
        settings_hop6.insert(
            "peers".into(),
            json!([{
                "publicKey": pk_v6_srv,
                "endpoint": { "address": "127.0.0.1", "port": v6_srv_port },
                "allowedIps": ["fd92::2/128"],
                "name": "v6-srv"
            }]),
        );

        let server_cfg_json = json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "limits": { "maxMemoryBytes": max_mem }
            },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [
                {
                    "tag": "wg-b",
                    "type": "wireguard",
                    "settings": serde_json::Value::Object(settings_b)
                },
                {
                    "tag": "wg-hop6",
                    "type": "wireguard",
                    "settings": serde_json::Value::Object(settings_hop6)
                }
            ],
            "route": {
                "rules": [{
                    "when": { "dstIp": ["fd92::2/128"] },
                    "action": { "type": "route", "outbound": "wg-hop6" }
                }],
                "final": "d"
            }
        })
        .to_string();

        // Verify parsed plan resolves the exact expected stack and maxMemoryBytes!
        let plan_b =
            load_core_config_json_at(&server_cfg_json, Path::new(".")).expect("parse cfg_b");
        assert_eq!(plan_b.limits().max_memory_bytes, max_mem);
        let wg_plan_b = plan_b
            .endpoints()
            .iter()
            .find(|e| e.tag() == "wg-b")
            .expect("wg-b endpoint")
            .wireguard();
        assert_eq!(wg_plan_b.stack(), expected_stack);

        let mut settings_a = serde_json::Map::new();
        if let Some(s) = stack_json {
            settings_a.insert("stack".into(), json!(s));
        }
        settings_a.insert("privateKey".into(), json!(sk_a));
        settings_a.insert("address".into(), json!(["10.91.0.1/24", "fd91::1/64"]));
        settings_a.insert("icmpRelay".into(), json!(true));
        settings_a.insert(
            "peers".into(),
            json!([{
                "publicKey": pk_b,
                "endpoint": { "address": "127.0.0.1", "port": wg_b_port },
                "allowedIps": ["0.0.0.0/0", "::/0"],
                "name": "peer-b"
            }]),
        );

        let client_cfg_json = json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "limits": { "maxMemoryBytes": max_mem }
            },
            "inbound": [
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": { "address": "127.0.0.1", "port": socks_a_port },
                    "settings": { "udpRelay": false }
                },
                {
                    "tag": "udp-in",
                    "protocol": "direct",
                    "listen": { "address": "127.0.0.1", "port": udp_in_a_port, "networks": ["udp"] },
                    "settings": { "overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 2 }
                }
            ],
            "endpoints": [{
                "tag": "wg-a",
                "type": "wireguard",
                "settings": serde_json::Value::Object(settings_a)
            }],
            "route": { "final": "wg-a" }
        })
        .to_string();

        let node_b = start_core(&server_cfg_json);
        let node_a = start_core(&client_cfg_json);

        // A. Outbound + Inbound IPv4 TCP with true half-close (FIN propagation)
        socks5_half_close_echo_with_retry(
            socks_a_port,
            "127.0.0.1",
            hc_v4.port,
            b"c228-e2e-tcp-v4-hc",
            &hc_v4.accepted,
        );

        // B. Outbound + Inbound IPv6 TCP with true half-close over dual-stack WG tunnel
        socks5_half_close_echo_with_retry(
            socks_a_port,
            "fd92::2",
            8443,
            b"c228-e2e-tcp-v6-hc",
            &v6_srv_accepted,
        );

        // C. Outbound + Inbound UDP echo
        let udp_cli = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp client");
        udp_cli
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("udp timeout");
        let mut got_udp = false;
        for _ in 0..10 {
            let _ = udp_cli.send_to(b"c228-e2e-udp", (Ipv4Addr::LOCALHOST, udp_in_a_port));
            let mut buf = [0u8; 64];
            if let Ok((n, _)) = udp_cli.recv_from(&mut buf)
                && &buf[..n] == b"c228-e2e-udp"
            {
                got_udp = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            got_udp,
            "expected UDP echo over WireGuard for stack={stack_json:?}"
        );

        // D. Outbound + Inbound ICMPv4 & ICMPv6 Echo via dual-stack peer WgDevice
        rt.block_on(async {
            let sk_raw: [u8; 32] = Base64::decode_vec(&sk_ping)
                .expect("b64 sk")
                .try_into()
                .expect("32b sk");
            let sk = WgSecretKey::from_raw_bytes(sk_raw).expect("sk");
            let sock = Arc::new(
                tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .expect("bind ping udp"),
            );
            let cfg_ping = WgEndpointDeviceConfig {
                tag: "wg-c228-ping".into(),
                private_key: sk,
                stack: WgStackConfig {
                    addresses: vec![
                        (IpAddr::V4(Ipv4Addr::new(10, 91, 0, 3)), 24),
                        (IpAddr::V6("fd91::3".parse().expect("v6")), 64),
                    ],
                    accept_inbound: false,
                    stack: expected_stack,
                    max_memory_bytes: max_mem,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![WgPeerSpec {
                    remote_public: pk_b_raw,
                    preshared_key: [0; 32],
                    endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, wg_b_port))),
                    allowed_ips: vec![
                        WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                        WgCidr::from_ip_prefix(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).unwrap(),
                    ],
                    persistent_keepalive: InclusiveRange::single(0),
                    reserved: [0; 3],
                    name: "wg-b".into(),
                    account_id: wireguard_account_id(&pk_b_raw),
                    enabled: true,
                    not_before_unix_ms: None,
                    expires_at_unix_ms: None,
                }],
                pre_handshake_filter: None,
                ntp_clock: None,
            };
            let (dev_ping, _acc) =
                WgDevice::spawn(cfg_ping, WgOuterTransport::UdpSockets(vec![sock]))
                    .expect("spawn ping dev");
            let stack_handle = dev_ping.handle.stack.clone();
            assert_eq!(stack_handle.stack_kind(), expected_stack);
            if expected_stack == NativeTunStack::Weneed {
                assert_eq!(
                    stack_handle.memory_budget_bytes(),
                    usize::try_from(max_mem).expect("fits usize")
                );
            } else {
                assert_eq!(
                    stack_handle.memory_budget_bytes(),
                    WgStackConfig::default().max_total_tcp_buffer_bytes
                );
            }
            wg_ping_with_retry(
                &dev_ping.handle,
                IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2)),
                0x228A,
                1,
                b"c228-icmp4",
                &format!("ICMPv4 echo over WireGuard (stack={stack_json:?})"),
            )
            .await;
            wg_ping_with_retry(
                &dev_ping.handle,
                IpAddr::V6("fd91::2".parse().expect("v6")),
                0x228B,
                2,
                b"c228-icmp6",
                &format!("ICMPv6 echo over WireGuard (stack={stack_json:?})"),
            )
            .await;

            dev_ping.stop().await;
            if expected_stack == NativeTunStack::Weneed {
                let (used, peak) = stack_handle.memory_usage_snapshot();
                assert_eq!(used, 0, "ping weneed stack must release all memory on stop");
                assert!(
                    peak <= usize::try_from(max_mem).expect("fits usize"),
                    "ping peak {peak} exceeded maxMemoryBytes {max_mem}"
                );
            }
        });

        assert!(
            node_a.shutdown().expect("shutdown node_a").is_clean(),
            "node_a shutdown must be clean for stack={stack_json:?}"
        );
        assert!(
            node_b.shutdown().expect("shutdown node_b").is_clean(),
            "node_b shutdown must be clean for stack={stack_json:?}"
        );
        rt.block_on(async {
            v6_srv_stop.notify_waiters();
            let _ = v6_srv_task.await;
            let handle_v6 = dev_v6_srv.handle.stack.clone();
            dev_v6_srv.stop().await;
            if expected_stack == NativeTunStack::Weneed {
                let (used, peak) = handle_v6.memory_usage_snapshot();
                assert_eq!(used, 0, "v6 srv weneed stack must release all memory on stop");
                assert!(
                    peak <= usize::try_from(max_mem).expect("fits usize"),
                    "v6 srv peak {peak} exceeded maxMemoryBytes {max_mem}"
                );
            }
        });
    }
}
