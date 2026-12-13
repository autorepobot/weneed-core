#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d43a_e2e_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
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

fn free_v4_ports<const N: usize>() -> [u16; N] {
    const MAX_ATTEMPTS: usize = 2048;
    let mut guards: Vec<(TcpListener, UdpSocket)> = Vec::with_capacity(N);
    let mut rejected: Vec<TcpListener> = Vec::new();
    let mut ports: Vec<u16> = Vec::with_capacity(N);
    for _ in 0..MAX_ATTEMPTS {
        if ports.len() == N {
            break;
        }
        let tcp = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
        let port = tcp.local_addr().unwrap().port();
        if ports.contains(&port) {
            rejected.push(tcp);
            continue;
        }
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(udp) => {
                ports.push(port);
                guards.push((tcp, udp));
            }
            Err(_) => {
                rejected.push(tcp);
            }
        }
    }
    assert_eq!(
        ports.len(),
        N,
        "failed to reserve {N} distinct dual TCP/UDP IPv4 loopback ports after {MAX_ATTEMPTS} attempts"
    );
    drop(rejected);
    drop(guards);
    ports.try_into().unwrap()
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
        let join = thread::Builder::new()
            .name("d43a-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = vec![0u8; 8192];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
                                }
                            }));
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

fn test_policy(establishment_secs: u64) -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let establishment = Duration::from_secs(establishment_secs);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(establishment.min(Duration::from_secs(10)), poll).unwrap(),
        establishment,
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(4), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(8))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn try_start_core(cfg_json: &str, dir: &Path, establishment_secs: u64) -> Result<CoreInstance, String> {
    let plan = load_core_config_json_at(cfg_json, dir).map_err(|e| format!("{e:?}"))?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy(establishment_secs))
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .map_err(|e| format!("{e:?}"))?
        .start()
        .map_err(|e| format!("{e:?}"))
}

fn is_transient_bind_error(err: &str) -> bool {
    err.contains("PermissionDenied") || err.contains("AddrInUse")
}

fn start_pair_with_retry<const N: usize, F>(
    dir: &Path,
    srv_est_secs: u64,
    cli_est_secs: u64,
    mut build: F,
) -> (CoreInstance, CoreInstance, [u16; N])
where
    F: FnMut([u16; N]) -> (serde_json::Value, serde_json::Value),
{
    for attempt in 0..8 {
        let ports = free_v4_ports::<N>();
        let (srv_cfg, cli_cfg) = build(ports);
        let srv = match try_start_core(&srv_cfg.to_string(), dir, srv_est_secs) {
            Ok(srv) => srv,
            Err(err) if is_transient_bind_error(&err) && attempt < 7 => continue,
            Err(err) => panic!("failed to start server core: {err}"),
        };
        let cli = match try_start_core(&cli_cfg.to_string(), dir, cli_est_secs) {
            Ok(cli) => cli,
            Err(err) if is_transient_bind_error(&err) && attempt < 7 => {
                drop(srv);
                continue;
            }
            Err(err) => panic!("failed to start client core: {err}"),
        };
        return (srv, cli, ports);
    }
    unreachable!("exhausted port bind retry loop")
}

fn socks5_connect_echo_stream(socks_port: u16, target_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth)?;
    if auth != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "socks5 auth mismatch",
        ));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    Ok(s)
}

fn socks5_tcp_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = socks5_connect_echo_stream(socks_port, target_port)?;
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential multi-protocol E2E matrix verifying brutal exchange across VLESS, VMess, Trojan, and Shadowsocks"
)]
fn brutal_exchange_e2e_vless_vmess_trojan_ss() {
    let dir = TempDirGuard::new("brutal_all_protos");
    let echo = EchoTcpServer::start();

    for (proto_name, mux_subproto, padding) in [
        ("vless", "h2mux", false),
        ("vmess", "smux", true),
        ("trojan", "yamux", false),
        ("shadowsocks", "h2mux", true),
    ] {
        let mk_in = |tag: &str, port: u16, with_brutal: bool| {
            let mpx = if with_brutal {
                json!({
                    "enabled": true,
                    "requirePadding": padding,
                    "brutal": {"enabled": true, "upMbps": 80, "downMbps": 120}
                })
            } else {
                json!({
                    "enabled": true,
                    "requirePadding": padding
                })
            };
            match proto_name {
                "vless" => json!({
                    "tag": tag,
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"users": [{"uuid": TEST_UUID}]}
                }),
                "vmess" => json!({
                    "tag": tag,
                    "protocol": "vmess",
                    "listen": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"users": [{"uuid": TEST_UUID}]}
                }),
                "trojan" => json!({
                    "tag": tag,
                    "protocol": "trojan",
                    "listen": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"users": [{"password": "pw"}]}
                }),
                "shadowsocks" => json!({
                    "tag": tag,
                    "protocol": "shadowsocks",
                    "listen": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"method": "aes-128-gcm", "password": "pw"}
                }),
                _ => unreachable!(),
            }
        };

        let mk_out = |tag: &str, port: u16| {
            let mpx = json!({
                "enabled": true,
                "protocol": mux_subproto,
                "padding": padding,
                "brutal": {"enabled": true, "upMbps": 50, "downMbps": 100}
            });
            match proto_name {
                "vless" => json!({
                    "tag": tag,
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"uuid": TEST_UUID}
                }),
                "vmess" => json!({
                    "tag": tag,
                    "protocol": "vmess",
                    "server": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"uuid": TEST_UUID}
                }),
                "trojan" => json!({
                    "tag": tag,
                    "protocol": "trojan",
                    "server": {"address": "127.0.0.1", "port": port},
                    "security": {"type": "none"},
                    "multiplex": mpx,
                    "settings": {"password": "pw"}
                }),
                "shadowsocks" => json!({
                    "tag": tag,
                    "protocol": "shadowsocks",
                    "server": {"address": "127.0.0.1", "port": port},
                    "multiplex": mpx,
                    "settings": {"method": "aes-128-gcm", "password": "pw"}
                }),
                _ => unreachable!(),
            }
        };

        let (_srv, _cli, [_, socks_ok_port, socks_no_brutal_port, _]) =
            start_pair_with_retry::<4, _>(&dir.0, 5, 3, |[srv_port, socks_ok_port, socks_no_brutal_port, srv_nobrutal_port]| {
                let srv_cfg = json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [
                        mk_in("in-brutal-on", srv_port, true),
                        mk_in("in-brutal-off", srv_nobrutal_port, false)
                    ],
                    "outbound": [{"tag": "direct", "protocol": "direct"}],
                    "route": {"final": "direct"}
                });
                let cli_cfg = json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [
                        {"tag": "socks-ok", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_ok_port}, "settings": {"udpRelay": false}},
                        {"tag": "socks-fail", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_no_brutal_port}, "settings": {"udpRelay": false}}
                    ],
                    "outbound": [
                        mk_out("out-ok", srv_port),
                        mk_out("out-fail", srv_nobrutal_port)
                    ],
                    "route": {
                        "rules": [
                            {"when": {"inbound": ["socks-ok"]}, "action": {"type": "route", "outbound": "out-ok"}},
                            {"when": {"inbound": ["socks-fail"]}, "action": {"type": "route", "outbound": "out-fail"}}
                        ],
                        "final": "out-ok"
                    }
                });
                (srv_cfg, cli_cfg)
            });

        // Paired brutal: two sequential/concurrent streams reuse carrier and succeed.
        for stream_idx in 0..2 {
            let msg = format!("d43a-brutal-{proto_name}-{mux_subproto}-{stream_idx}");
            let echoed = socks5_tcp_echo(socks_ok_port, echo.port, msg.as_bytes()).unwrap_or_else(|err| {
                panic!("{proto_name}/{mux_subproto} stream {stream_idx} failed: {err}");
            });
            assert_eq!(echoed, msg.as_bytes());
        }

        // On Linux, client brutal enabled vs server brutal disabled must fail cleanly.
        // On non-Linux, TCP Brutal is ignored so client must NOT send `_BrutalBwExchange` and succeeds.
        #[cfg(target_os = "linux")]
        {
            let rejected = socks5_tcp_echo(socks_no_brutal_port, echo.port, b"must-fail");
            assert!(
                rejected.is_err(),
                "{proto_name}/{mux_subproto} must fail when server disables brutal"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let echoed = socks5_tcp_echo(
                socks_no_brutal_port,
                echo.port,
                b"non-linux-ignores-brutal",
            )
            .unwrap_or_else(|err| {
                panic!(
                    "{proto_name}/{mux_subproto} must ignore brutal on non-Linux and skip _BrutalBwExchange: {err}"
                );
            });
            assert_eq!(echoed, b"non-linux-ignores-brutal");
        }
    }
}

#[test]
fn general_limits_max_streams_per_conn_and_scale_up_e2e() {
    let dir = TempDirGuard::new("brutal_limits");
    let echo = EchoTcpServer::start();
    let (_srv, _cli, [_, socks_scale_port, socks_cap_port]) =
        start_pair_with_retry::<3, _>(&dir.0, 5, 2, |[srv_port, socks_scale_port, socks_cap_port]| {
            let srv_cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vless-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": srv_port},
                    "multiplex": {"enabled": true},
                    "settings": {"users": [{"uuid": TEST_UUID}]}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            });

            // global maxStreamsPerConnection = 1:
            // - out-scale (maxConnections=2) scales up a 2nd carrier when stream 1 is active
            // - out-cap (maxConnections=1) holds at 1 active stream and cannot accept 2nd concurrently within deadline
            let cli_cfg = json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"maxStreamsPerConnection": 1}
                },
                "inbound": [
                    {"tag": "socks-scale", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_scale_port}, "settings": {"udpRelay": false}},
                    {"tag": "socks-cap", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_cap_port}, "settings": {"udpRelay": false}}
                ],
                "outbound": [
                    {
                        "tag": "out-scale",
                        "protocol": "vless",
                        "server": {"address": "127.0.0.1", "port": srv_port},
                        "multiplex": {"enabled": true, "protocol": "smux", "maxConnections": 2},
                        "settings": {"uuid": TEST_UUID}
                    },
                    {
                        "tag": "out-cap",
                        "protocol": "vless",
                        "server": {"address": "127.0.0.1", "port": srv_port},
                        "multiplex": {"enabled": true, "protocol": "smux", "maxConnections": 1},
                        "settings": {"uuid": TEST_UUID}
                    }
                ],
                "route": {
                    "rules": [
                        {"when": {"inbound": ["socks-scale"]}, "action": {"type": "route", "outbound": "out-scale"}},
                        {"when": {"inbound": ["socks-cap"]}, "action": {"type": "route", "outbound": "out-cap"}}
                    ],
                    "final": "out-scale"
                }
            });
            (srv_cfg, cli_cfg)
        });

    // Hold 1st stream open on out-scale while 2nd opens cleanly on new carrier.
    let mut s1 = socks5_connect_echo_stream(socks_scale_port, echo.port).unwrap();
    s1.write_all(b"scale-1").unwrap();
    let mut r1 = [0u8; 7];
    s1.read_exact(&mut r1).unwrap();
    assert_eq!(&r1, b"scale-1");

    let r2 = socks5_tcp_echo(socks_scale_port, echo.port, b"scale-2").unwrap();
    assert_eq!(&r2, b"scale-2");
    drop(s1);

    // Hold 1st stream open on out-cap (maxConnections=1, eff maxStreamsPerConnection=1) -> 2nd must wait/fail while held.
    let mut c1 = socks5_connect_echo_stream(socks_cap_port, echo.port).unwrap();
    c1.write_all(b"cap-1").unwrap();
    let mut c1_rep = [0u8; 5];
    c1.read_exact(&mut c1_rep).unwrap();
    assert_eq!(&c1_rep, b"cap-1");

    let c2_err = socks5_tcp_echo(socks_cap_port, echo.port, b"cap-2");
    assert!(
        c2_err.is_err(),
        "second concurrent stream must respect global maxStreamsPerConnection=1 when maxConnections=1"
    );
    drop(c1);

    // Once c1 closes and its synchronous SOCKS5 relay observes EOF, a subsequent stream succeeds on out-cap.
    let c3 = {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match socks5_tcp_echo(socks_cap_port, echo.port, b"cap-after-close") {
                Ok(out) => break out,
                Err(_) if std::time::Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) => panic!("stream after closing c1 failed: {err}"),
            }
        }
    };
    assert_eq!(&c3, b"cap-after-close");
}
