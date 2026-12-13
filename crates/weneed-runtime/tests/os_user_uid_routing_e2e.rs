#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_network_source::{SocketProcessOwner, SocketTransport, find_socket_process_owner};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_c219_e2e_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_tcp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_tcp_port()
}

fn free_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_udp_port()
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn start_core(cfg_json: &str, dir: &Path) -> (CoreInstance, usize) {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let warnings = plan.warnings().len();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap();
    (prepared.start().unwrap(), warnings)
}

fn current_process_owner() -> SocketProcessOwner {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(srv_addr).unwrap();
    let _accepted = listener.accept().unwrap();
    let cli_addr = client.local_addr().unwrap();
    let owner = find_socket_process_owner(SocketTransport::Tcp, cli_addr, Some(srv_addr))
        .expect("current process socket owner");
    assert_eq!(
        owner.pid,
        Some(std::process::id()),
        "socket owner PID must match current process PID"
    );
    #[cfg(all(unix, not(target_os = "ios")))]
    {
        let expected_uid = weneed_network_source::effective_uid();
        assert_eq!(
            owner.os_uid,
            Some(expected_uid),
            "socket owner os_uid must match effective_uid()"
        );
        let id_out = std::process::Command::new("id").arg("-un").output();
        match id_out {
            Ok(out) if out.status.success() => {
                let expected_user = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !expected_user.is_empty() && expected_user != expected_uid.to_string() {
                    assert_eq!(
                        owner.os_user.as_deref(),
                        Some(expected_user.as_str()),
                        "socket owner os_user must match independent `id -un`"
                    );
                }
            }
            #[cfg(target_os = "freebsd")]
            other => panic!("independent `id -un` failed on FreeBSD: {other:?}"),
            #[cfg(not(target_os = "freebsd"))]
            _ => {}
        }
    }
    owner
}

struct EchoTcpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start(tag: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("c219-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    let mut reply = Vec::with_capacity(tag.len() + n);
                                    reply.extend_from_slice(tag);
                                    reply.extend_from_slice(&buf[..n]);
                                    if stream.write_all(&reply).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
                                }
                            });
                            workers.push(h);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
                for h in workers {
                    let _ = h.join();
                }
            })
            .unwrap();
        Self {
            port,
            hits,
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

struct EchoUdpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start(tag: &'static [u8]) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("c219-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let mut reply = Vec::with_capacity(tag.len() + n);
                            reply.extend_from_slice(tag);
                            reply.extend_from_slice(&buf[..n]);
                            let _ = sock.send_to(&reply, peer);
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
            .unwrap();
        Self {
            port,
            hits,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = sock.send_to(b"bye", SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)));
        }
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_exchange(proxy_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut stream = loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                break s;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("failed connecting to socks5 127.0.0.1:{proxy_port}: {e}"),
        }
    };
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method_rep = [0u8; 2];
    stream.read_exact(&mut method_rep).unwrap();
    assert_eq!(method_rep, [0x05, 0x00]);

    let mut req = Vec::from([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1]);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT failed: {rep:?}");

    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
    let mut out = vec![0u8; 256];
    let n = stream.read(&mut out).unwrap();
    out.truncate(n);
    out
}

fn udp_direct_exchange(proxy_port: u16, payload: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.send_to(payload, (Ipv4Addr::LOCALHOST, proxy_port)).unwrap();
    let mut buf = vec![0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn flip_case(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

fn encode_a_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    out
}

fn decode_last_ipv4_answer(packet: &[u8]) -> [u8; 4] {
    assert!(packet.len() >= 16, "DNS reply too short: {}", packet.len());
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    assert!(ancount >= 1, "expected at least 1 DNS answer, packet={packet:?}");
    let len = packet.len();
    [packet[len - 4], packet[len - 3], packet[len - 2], packet[len - 1]]
}

#[test]
fn live_tcp_and_udp_os_user_process_routing_auto() {
    let dir = TempDirGuard::new("t1");
    let owner = current_process_owner();
    let os_user = owner.os_user.clone().expect("os_user");
    let proc_name = owner.process_name.clone().expect("process_name");
    let proc_path = owner.process_path.clone().expect("process_path");

    let tcp_a = EchoTcpServer::start(b"A:");
    let tcp_b = EchoTcpServer::start(b"B:");
    let udp_a = EchoUdpServer::start(b"UA:");
    let udp_b = EchoUdpServer::start(b"UB:");
    let socks_port = free_tcp_port();
    let udp_in_port = free_udp_port();

    let (rule_proc_name, rule_proc_path, regex_path) = if cfg!(windows) {
        let flipped_name = flip_case(&proc_name);
        let slash_path = flip_case(&proc_path).replace('\\', "/");
        let escaped_name = proc_name.replace('.', r"\.");
        (flipped_name, slash_path, format!("/{escaped_name}$"))
    } else {
        (proc_name.clone(), proc_path.clone(), format!("{}$", proc_name.replace('.', r"\.")))
    };

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"udpRelay": false}
            },
            {
                "tag": "direct-udp-in",
                "protocol": "direct",
                "listen": {"address": "127.0.0.1", "port": udp_in_port, "networks": ["udp"]},
                "settings": {"overrideAddress": "127.0.0.1", "overridePort": udp_b.port}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "findProcess": "auto",
            "rules": [
                {
                    "when": {"all": [
                        {"network": ["tcp"]},
                        {"osUser": [os_user.clone()]},
                        {"processName": [rule_proc_name.clone()]},
                        {"processPath": [rule_proc_path.clone()]},
                        {"processPathRegex": [regex_path.clone()]}
                    ]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": tcp_a.port}
                },
                {
                    "when": {"all": [
                        {"network": ["udp"]},
                        {"osUser": [os_user]},
                        {"processName": [rule_proc_name]}
                    ]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": udp_a.port}
                }
            ],
            "final": "direct"
        }
    });

    let (core, warnings) = start_core(&cfg.to_string(), &dir.0);
    assert_eq!(warnings, 0);

    let tcp_reply = socks5_exchange(socks_port, tcp_b.port, b"ping-tcp");
    assert_eq!(tcp_reply, b"A:ping-tcp");
    assert_eq!(tcp_a.hits.load(Ordering::Acquire), 1);
    assert_eq!(tcp_b.hits.load(Ordering::Acquire), 0);

    let udp_reply = udp_direct_exchange(udp_in_port, b"ping-udp");
    assert_eq!(udp_reply, b"UA:ping-udp");
    assert_eq!(udp_a.hits.load(Ordering::Acquire), 1);
    assert_eq!(udp_b.hits.load(Ordering::Acquire), 0);

    let _ = core.shutdown();
}

#[test]
fn windows_os_uid_and_not_os_uid_evaluate_unknown() {
    let dir = TempDirGuard::new("t2");
    let echo_a = EchoTcpServer::start(b"A:");
    let echo_b = EchoTcpServer::start(b"B:");
    let echo_miss = EchoTcpServer::start(b"M:");
    let socks_port = free_tcp_port();

    #[cfg(all(unix, not(target_os = "ios")))]
    let non_matching_uid = {
        let uid = weneed_network_source::effective_uid();
        if uid == 42_000_001 {
            42_000_002
        } else {
            42_000_001
        }
    };
    #[cfg(not(all(unix, not(target_os = "ios"))))]
    let non_matching_uid = 42_000_001_u32;

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "findProcess": "auto",
            "rules": [
                {
                    "when": {"osUid": [non_matching_uid]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": echo_miss.port}
                },
                {
                    "when": {"osUid": [0, "1010000-1019999"]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": echo_a.port}
                },
                {
                    "when": {"not": {"osUid": [0]}},
                    "action": {"type": "route", "outbound": "direct", "overridePort": echo_a.port}
                }
            ],
            "final": "direct"
        }
    });

    let (core, _) = start_core(&cfg.to_string(), &dir.0);
    let reply = socks5_exchange(socks_port, echo_b.port, b"uid-check");
    assert_eq!(
        echo_miss.hits.load(Ordering::Acquire),
        0,
        "non-matching osUid rule must never match"
    );
    if cfg!(windows) {
        assert_eq!(reply, b"B:uid-check");
        assert_eq!(echo_a.hits.load(Ordering::Acquire), 0);
        assert_eq!(echo_b.hits.load(Ordering::Acquire), 1);
    } else {
        assert_eq!(reply, b"A:uid-check");
        assert_eq!(echo_a.hits.load(Ordering::Acquire), 1);
    }
    let _ = core.shutdown();
}

#[test]
fn find_process_off_warns_and_suppresses_collection() {
    let dir = TempDirGuard::new("t3");
    let owner = current_process_owner();
    let os_user = owner.os_user.expect("os_user");
    let proc_name = owner.process_name.expect("process_name");
    let echo_a = EchoTcpServer::start(b"A:");
    let echo_b = EchoTcpServer::start(b"B:");
    let socks_port = free_tcp_port();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "findProcess": "off",
            "rules": [
                {
                    "when": {"osUser": [os_user]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": echo_a.port}
                },
                {
                    "when": {"not": {"processName": [proc_name]}},
                    "action": {"type": "route", "outbound": "direct", "overridePort": echo_a.port}
                }
            ],
            "final": "direct"
        }
    });

    let plan = load_core_config_json_at(&cfg.to_string(), &dir.0).unwrap();
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.to_string().contains("$.route.findProcess")),
        "expected $.route.findProcess off warning, got {:?}",
        plan.warnings()
    );
    let (core, _) = start_core(&cfg.to_string(), &dir.0);
    let reply = socks5_exchange(socks_port, echo_b.port, b"off-check");
    assert_eq!(reply, b"B:off-check");
    assert_eq!(echo_a.hits.load(Ordering::Acquire), 0);
    assert_eq!(echo_b.hits.load(Ordering::Acquire), 1);
    let _ = core.shutdown();
}

#[test]
fn dns_os_user_and_doh_trusted_xff_rewrite_skip() {
    let dir = TempDirGuard::new("t4");
    let owner = current_process_owner();
    let os_user = owner.os_user.expect("os_user");
    let udp_dns_port = free_udp_port();
    let doh_port = free_tcp_port();
    let socks_port = free_tcp_port();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "hosts-match", "type": "hosts", "settings": {"entries": {"proc-dns.test": "127.0.0.11"}}},
                {"tag": "hosts-final", "type": "hosts", "settings": {"entries": {"proc-dns.test": "127.0.0.22"}}}
            ],
            "rules": [
                {"when": {"osUser": [os_user]}, "action": {"type": "route", "resolver": "hosts-match"}},
                {"when": {"not": {"osUser": ["unlikely-nonexistent-user-xyz"]}}, "action": {"type": "route", "resolver": "hosts-match"}}
            ],
            "final": "hosts-final"
        },
        "inbound": [
            {
                "tag": "dns-udp",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": udp_dns_port, "networks": ["udp"]},
                "settings": {"mode": "plain"}
            },
            {
                "tag": "dns-doh",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": doh_port},
                "settings": {"mode": "doh", "path": "/dns-query", "trustedXForwardedFor": ["127.0.0.1/32"]}
            },
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"udpRelay": false}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"findProcess": "auto", "rules": [], "final": "direct"}
    });

    let (core, _) = start_core(&cfg.to_string(), &dir.0);
    let q = encode_a_query(0x4242, "proc-dns.test");

    // 1. Direct local UDP DNS query resolves current process osUser -> hosts-match (127.0.0.11).
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    udp.send_to(&q, (Ipv4Addr::LOCALHOST, udp_dns_port)).unwrap();
    let mut rbuf = [0u8; 512];
    let (n, _) = udp.recv_from(&mut rbuf).unwrap();
    assert_eq!(decode_last_ipv4_answer(&rbuf[..n]), [127, 0, 0, 11]);

    // 2. DoH query behind trustedXForwardedFor with X-Forwarded-For skips process lookup -> hosts-final (127.0.0.22).
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, doh_port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let http_req = format!(
        "POST /dns-query HTTP/1.1\r\nHost: 127.0.0.1:{doh_port}\r\nContent-Type: application/dns-message\r\nX-Forwarded-For: 198.51.100.77\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    );
    stream.write_all(http_req.as_bytes()).unwrap();
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();
    let mut http_resp = Vec::new();
    stream.read_to_end(&mut http_resp).unwrap();
    let sep = http_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP separator in DoH reply");
    let header_str = std::str::from_utf8(&http_resp[..sep]).unwrap();
    assert!(header_str.starts_with("HTTP/1.1 200"), "unexpected DoH header: {header_str}");
    assert_eq!(decode_last_ipv4_answer(&http_resp[sep + 4..]), [127, 0, 0, 22]);

    let _ = core.shutdown();
}

#[test]
fn local_auto_reload_dynamically_activates_find_process_auto() {
    let dir = TempDirGuard::new("t5");
    let owner = current_process_owner();
    let os_user = owner.os_user.expect("os_user");
    let proc_name = owner.process_name.expect("process_name");
    let echo_a = EchoTcpServer::start(b"A:");
    let echo_b = EchoTcpServer::start(b"B:");
    let socks_port = free_tcp_port();

    let rs_path = dir.0.join("dyn-proc.json");
    std::fs::write(
        &rs_path,
        serde_json::to_string(&json!({
            "version": 1,
            "rules": [{"domain": ["initial-never-match.invalid"]}]
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "dyn-proc",
            "type": "local",
            "settings": {"format": "weneedJson", "path": rs_path, "autoReload": true}
        }],
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "findProcess": "auto",
            "rules": [{
                "when": {"ruleSet": ["dyn-proc"]},
                "action": {"type": "route", "outbound": "direct", "overridePort": echo_a.port}
            }],
            "final": "direct"
        }
    });

    let plan = load_core_config_json_at(&cfg.to_string(), &dir.0).unwrap();
    assert!(
        !plan.routing().unwrap().should_collect_process(),
        "initially domain-only ruleSet should keep findProcess=auto inactive"
    );

    let (core, warnings) = start_core(&cfg.to_string(), &dir.0);
    assert_eq!(warnings, 0);

    // Initially routes through final -> echo_b.
    assert_eq!(socks5_exchange(socks_port, echo_b.port, b"before"), b"B:before");
    assert_eq!(echo_a.hits.load(Ordering::Acquire), 0);
    assert_eq!(echo_b.hits.load(Ordering::Acquire), 1);

    // Dynamically add osUser + processName into local.autoReload ruleSet without restarting Core.
    std::fs::write(
        &rs_path,
        serde_json::to_string(&json!({
            "version": 1,
            "rules": [{"all": [{"osUser": [os_user]}, {"processName": [proc_name]}]}]
        }))
        .unwrap(),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut routed_a = false;
    while Instant::now() < deadline {
        if socks5_exchange(socks_port, echo_b.port, b"after") == b"A:after" {
            routed_a = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(
        routed_a && echo_a.hits.load(Ordering::Acquire) >= 1,
        "local.autoReload did not dynamically activate findProcess=auto in time (echo_a_hits={})",
        echo_a.hits.load(Ordering::Acquire)
    );

    let _ = core.shutdown();
}
