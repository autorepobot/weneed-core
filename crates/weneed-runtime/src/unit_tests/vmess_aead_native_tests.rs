// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! White-box verification tests for Native JSON `VMess` AEAD.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
#[cfg(feature = "tun-tcp")]
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
#[cfg(feature = "tun-tcp")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use base64ct::{Base64, Encoding};
#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use serde_json::json;
use weneed_config_adapter::{CoreConfigPlan, load_core_config_json_at, parse_native_config_json};
use weneed_routing_core::FirstAddress;
use weneed_vmess_wire::{
    Address, BodyOptions, ClientSession, Command, Destination, Security as WireSecurity,
    SessionMaterial, VmessAuthLengthMode, cmd_key, create_auth_id,
};

use crate::ntp_sync::{NtpClock, system_now_unix_ms};
use crate::vmess_accounts::{VmessAuthOutcome, VmessHeaderAuthOutcome, VmessInboundRuntime};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy,
    GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "11111111-2222-3333-4444-555555555555";
const TEST_UUID_BYTES: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed-vmess-c217-{tag}-{}-{nanos}",
            std::process::id()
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

fn free_v4_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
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
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 1,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    prepare_core(cfg_json, dir).unwrap().start().unwrap()
}

fn prepare_core(
    cfg_json: &str,
    dir: &Path,
) -> Result<crate::PreparedCorePlan, crate::CorePrepareError> {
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

    let plan: CoreConfigPlan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    if plan.dns().is_some() {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_vless_client(client_cfg)
            .prepare()
    } else {
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy)
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_vless_client(client_cfg)
            .prepare()
    }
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
            .name("vmess-test-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 8192];
                                loop {
                                    match stream.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if stream.write_all(&buf[..n]).is_err() {
                                                break;
                                            }
                                            let _ = stream.flush();
                                        }
                                    }
                                }
                            });
                            workers.push(h);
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
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "tun-tcp")]
#[derive(Debug, Default)]
struct UdpEchoStats {
    hits: AtomicUsize,
    replies: AtomicUsize,
    failure: std::sync::OnceLock<String>,
}

#[cfg(feature = "tun-tcp")]
struct EchoUdpServer {
    port: u16,
    stats: Arc<UdpEchoStats>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "tun-tcp")]
impl EchoUdpServer {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(UdpEchoStats::default());
        let stop_flag = Arc::clone(&stop);
        let worker = Arc::clone(&stats);
        let join = thread::Builder::new()
            .name("vmess-test-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            worker.hits.fetch_add(1, Ordering::AcqRel);
                            let sent = sock.send_to(&buf[..n], peer);
                            if !matches!(sent, Ok(bytes) if bytes == n) {
                                let _ = worker
                                    .failure
                                    .set(format!("send_to({peer}, {n}): {sent:?}"));
                                break;
                            }
                            worker.replies.fetch_add(1, Ordering::Release);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(err) => {
                            let _ = worker.failure.set(format!("recv_from: {err:?}"));
                            break;
                        }
                    }
                }
            })
            .unwrap();
        Self {
            port,
            stats,
            stop,
            join: Some(join),
        }
    }
}

#[cfg(feature = "tun-tcp")]
impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "tun-tcp")]
async fn receive_udp_echo(
    socket: &tokio::net::UdpSocket,
    relay: SocketAddr,
    expected: &[u8],
) -> std::io::Result<()> {
    // Leave room for one extra byte so a truncated longer datagram cannot match.
    let mut buf = vec![0; expected.len() + 1];
    let (len, peer) = socket.recv_from(&mut buf).await?;
    if peer != relay || &buf[..len] != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected UDP echo from {peer} (wanted {relay}), received {len} bytes"),
        ));
    }
    Ok(())
}

#[cfg(feature = "tun-tcp")]
async fn probe_udp_first_packet(
    relay: SocketAddr,
    message: &str,
    retry_after: Option<Duration>,
    sources: &mut Vec<SocketAddr>,
) -> std::io::Result<()> {
    async fn send_once(
        relay: SocketAddr,
        payload: &[u8],
        sources: &mut Vec<SocketAddr>,
    ) -> std::io::Result<tokio::net::UdpSocket> {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        sources.push(socket.local_addr()?);
        if socket.send_to(payload, relay).await? != payload.len() {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        Ok(socket)
    }

    let first = send_once(relay, message.as_bytes(), sources).await?;
    let reply = receive_udp_echo(&first, relay, message.as_bytes());
    tokio::pin!(reply);
    let Some(wait) = retry_after else {
        return reply.await;
    };
    if let Ok(result) = tokio::time::timeout(wait, &mut reply).await {
        return result;
    }

    // Direct UDP keys sessions by source address. Keep the first socket open so
    // the second probe must create a fresh session and a late first reply is valid.
    let alternate = format!("{message}-alternate");
    let second = send_once(relay, alternate.as_bytes(), sources).await?;
    tokio::select! {
        biased;
        result = reply => result,
        result = receive_udp_echo(&second, relay, alternate.as_bytes()) => result,
    }
}

#[cfg(feature = "tun-tcp")]
#[tokio::test]
async fn vmess_udp_probe_recovers_from_silence_without_warming_the_original_session() {
    for answer_first in [false, true] {
        let relay = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut sources = Vec::new();
        let probe = probe_udp_first_packet(
            relay.local_addr().unwrap(),
            "probe",
            Some(Duration::from_millis(25)),
            &mut sources,
        );
        let serve = async {
            let mut buf = [0; 64];
            let (n, first) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"probe");
            let (n, second) = relay.recv_from(&mut buf).await.unwrap();
            assert_ne!(
                first, second,
                "the fallback must start a new direct UDP session"
            );
            assert_eq!(&buf[..n], b"probe-alternate");
            if answer_first {
                relay.send_to(b"probe", first).await.unwrap();
            } else {
                relay.send_to(&buf[..n], second).await.unwrap();
            }
        };
        let (reply, ()) =
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(probe, serve) })
                .await
                .expect("no response to independent UDP probes");
        reply.unwrap();
        assert_eq!(sources.len(), 2);
    }
}

#[cfg(feature = "tun-tcp")]
#[tokio::test]
async fn vmess_udp_probe_rejects_wrong_payload_or_source_without_retry() {
    let relay = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let other = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    for wrong_source in [false, true] {
        let mut sources = Vec::new();
        let probe = probe_udp_first_packet(
            relay.local_addr().unwrap(),
            "probe",
            Some(Duration::from_secs(2)),
            &mut sources,
        );
        let serve = async {
            let (_, peer) = relay.recv_from(&mut [0; 64]).await.unwrap();
            if wrong_source {
                other.send_to(b"probe", peer).await.unwrap();
            } else {
                relay.send_to(b"probe!", peer).await.unwrap();
            }
        };
        let (reply, ()) =
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(probe, serve) })
                .await
                .expect("invalid UDP response was ignored");
        assert_eq!(reply.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(sources.len(), 1);
    }
}

fn socks5_tcp_connect(socks_port: u16, target_host: Ipv4Addr, target_port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    let ip = target_host.octets();
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&ip);
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT failed: rep={rep:?}");
    let skip = match rep[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).unwrap();
            usize::from(l[0]) + 2
        }
        other => panic!("unexpected SOCKS5 atyp {other}"),
    };
    let mut tail = vec![0u8; skip];
    s.read_exact(&mut tail).unwrap();
    s
}

fn build_vmess_inbound_runtime(tag: &str, max_replays: usize, clock: Arc<NtpClock>) -> VmessInboundRuntime {
    let cfg = json!({
        "inbound": [{
            "tag": tag,
            "protocol": "vmess",
            "listen": { "address": "127.0.0.1", "port": 18080 },
            "settings": {
                "users": [{ "uuid": TEST_UUID }],
                "limits": { "maxReplays": max_replays }
            }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    })
    .to_string();
    let plan = parse_native_config_json(&cfg).unwrap();
    let vm = plan.inbounds()[0].vmess().unwrap();
    VmessInboundRuntime::from_plan(vm).with_clock(clock)
}

fn clock_secs(clock: &NtpClock) -> i64 {
    clock.now_unix_ms().div_euclid(1000)
}

#[test]
fn vmess_replay_capacity_and_per_inbound_isolation() {
    let base_ms = system_now_unix_ms();
    let clock = Arc::new(NtpClock::new(true));
    clock.apply_sample(0, base_ms, 1);

    let rt_a = build_vmess_inbound_runtime("vm-a", 2, Arc::clone(&clock));
    let rt_b = build_vmess_inbound_runtime("vm-b", 2, Arc::clone(&clock));

    let ck = cmd_key(&TEST_UUID_BYTES);
    let now_secs = clock_secs(&clock);

    let aid1 = create_auth_id(&ck, now_secs, [0x01; 4]);
    let cand1 = match rt_a.authenticate_header(&aid1) {
        VmessHeaderAuthOutcome::Matched(c) => c,
        other => panic!("expected Matched for aid1, got {other:?}"),
    };
    assert!(matches!(
        rt_a.admit_session(&cand1, [0xA1; 16], [0xB1; 16]),
        VmessAuthOutcome::Authenticated(_)
    ));

    // Duplicate AuthID is rejected cleanly as Replay.
    assert!(matches!(
        rt_a.authenticate_header(&aid1),
        VmessHeaderAuthOutcome::Replay
    ));

    // Fresh AuthID reusing prior (uuid, requestKey, requestIV) SessionHistory is rejected on admit_session.
    let aid2 = create_auth_id(&ck, now_secs, [0x02; 4]);
    let cand2 = match rt_a.authenticate_header(&aid2) {
        VmessHeaderAuthOutcome::Matched(c) => c,
        other => panic!("expected Matched for aid2, got {other:?}"),
    };
    assert!(matches!(
        rt_a.admit_session(&cand2, [0xA1; 16], [0xB1; 16]),
        VmessAuthOutcome::Replay
    ));

    // Second distinct session fills maxReplays=2 on rt_a.
    assert!(matches!(
        rt_a.admit_session(&cand2, [0xA2; 16], [0xB2; 16]),
        VmessAuthOutcome::Authenticated(_)
    ));

    let aid3 = create_auth_id(&ck, now_secs, [0x03; 4]);
    assert!(matches!(
        rt_a.authenticate_header(&aid3),
        VmessHeaderAuthOutcome::CapacityExhausted
    ));

    // Per-inbound isolation: rt_b shares the same user UUID & NtpClock yet still admits (aid1, key1, iv1).
    let cand_b = match rt_b.authenticate_header(&aid1) {
        VmessHeaderAuthOutcome::Matched(c) => c,
        other => panic!("expected rt_b isolation Matched, got {other:?}"),
    };
    assert!(matches!(
        rt_b.admit_session(&cand_b, [0xA1; 16], [0xB1; 16]),
        VmessAuthOutcome::Authenticated(_)
    ));

    // Advancing NtpClock past retention evicts old replay state and recovers capacity.
    clock.apply_sample(300_000, base_ms, 1);
    let advanced_secs = clock_secs(&clock);
    let aid4 = create_auth_id(&ck, advanced_secs, [0x04; 4]);
    let cand4 = match rt_a.authenticate_header(&aid4) {
        VmessHeaderAuthOutcome::Matched(c) => c,
        other => panic!("expected recovery after clock eviction, got {other:?}"),
    };
    assert!(matches!(
        rt_a.admit_session(&cand4, [0xA4; 16], [0xB4; 16]),
        VmessAuthOutcome::Authenticated(_)
    ));
}

#[test]
fn vmess_ntp_window_and_clock_rollback_pause_recovery() {
    let base_ms = system_now_unix_ms();
    let clock = Arc::new(NtpClock::new(true));
    clock.apply_sample(0, base_ms, 1);

    let rt = build_vmess_inbound_runtime("vm-ntp", 32, Arc::clone(&clock));
    let ck = cmd_key(&TEST_UUID_BYTES);
    let now_secs = clock_secs(&clock);

    // Within +-120s succeeds.
    let aid_plus_110 = create_auth_id(&ck, now_secs + 110, [0x11; 4]);
    let aid_minus_110 = create_auth_id(&ck, now_secs - 110, [0x12; 4]);
    assert!(matches!(
        rt.authenticate_header(&aid_plus_110),
        VmessHeaderAuthOutcome::Matched(_)
    ));
    assert!(matches!(
        rt.authenticate_header(&aid_minus_110),
        VmessHeaderAuthOutcome::Matched(_)
    ));

    // Outside +-120s fails with TimestampOutOfWindow.
    let aid_plus_150 = create_auth_id(&ck, now_secs + 150, [0x13; 4]);
    let aid_minus_150 = create_auth_id(&ck, now_secs - 150, [0x14; 4]);
    assert!(matches!(
        rt.authenticate_header(&aid_plus_150),
        VmessHeaderAuthOutcome::TimestampOutOfWindow
    ));
    assert!(matches!(
        rt.authenticate_header(&aid_minus_150),
        VmessHeaderAuthOutcome::TimestampOutOfWindow
    ));

    // Step clock backwards -> ClockRollback pause prevents header admission until recovered.
    clock.apply_sample(-60_000, base_ms, 1);
    let rolled_secs = clock_secs(&clock);
    let aid_rolled = create_auth_id(&ck, rolled_secs, [0x15; 4]);
    assert!(matches!(
        rt.authenticate_header(&aid_rolled),
        VmessHeaderAuthOutcome::ClockRollback
    ));

    // Step clock forward past prior high-water mark -> recovers cleanly.
    clock.apply_sample(5_000, base_ms, 1);
    let recovered_secs = clock_secs(&clock);
    let aid_recovered = create_auth_id(&ck, recovered_secs, [0x16; 4]);
    assert!(matches!(
        rt.authenticate_header(&aid_recovered),
        VmessHeaderAuthOutcome::Matched(_)
    ));
}

#[test]
fn vmess_raw_tcp_none_deterministic_drain() {
    let clock = Arc::new(NtpClock::new(false));
    let rt1 = build_vmess_inbound_runtime("vm-drain-1", 16, Arc::clone(&clock));
    let rt2 = build_vmess_inbound_runtime("vm-drain-2", 16, Arc::clone(&clock));

    let prefix_a = [0x5Au8; 42];
    let prefix_b = [0xA5u8; 42];
    let t1_a = rt1.deterministic_drain_target(&prefix_a);
    let t1_a_repeat = rt1.deterministic_drain_target(&prefix_a);
    let t1_b = rt1.deterministic_drain_target(&prefix_b);
    let t2_a = rt2.deterministic_drain_target(&prefix_a);
    assert!((1024..4096).contains(&t1_a));
    assert_eq!(t1_a, t1_a_repeat);
    assert!((1024..4096).contains(&t1_b));
    assert!((1024..4096).contains(&t2_a));

    // Live raw-TCP-none server probe: does not close immediately after 42 invalid bytes,
    // and finishes/closes once >= 1024..4096 junk bytes are streamed.
    let dir = TempDirGuard::new("drain");
    let vm_port = free_v4_port();
    let srv_cfg = json!({
        "inbound": [{
            "tag": "vm-in",
            "protocol": "vmess",
            "listen": { "address": "127.0.0.1", "port": vm_port },
            "settings": { "users": [{ "uuid": TEST_UUID }] },
            "transport": { "type": "tcp" },
            "security": { "type": "none" }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    })
    .to_string();
    let _srv = start_core(&srv_cfg, &dir.0);

    let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, vm_port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_millis(180))).unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    conn.write_all(&prefix_a).unwrap();
    conn.flush().unwrap();

    // Server must NOT drop immediately at 42 bytes while waiting to drain >=1024 bytes.
    let mut probe_reply = [0u8; 16];
    let early = conn.read(&mut probe_reply);
    assert!(
        matches!(
            early,
            Err(ref e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ),
        "raw-TCP-none closed prematurely before deterministic drain: {early:?}"
    );

    // Stream 64-byte chunks until server closes after reaching its [1024, 4096) target.
    conn.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    let chunk = [0xCCu8; 64];
    let mut total_sent = prefix_a.len();
    let mut closed = false;
    for _ in 0..100 {
        if conn.write_all(&chunk).is_err() {
            closed = true;
            break;
        }
        total_sent += chunk.len();
        match conn.read(&mut probe_reply) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(n) => panic!("unexpected server response bytes ({n}) on invalid AuthID"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => {
                closed = true;
                break;
            }
        }
        if total_sent > 5120 {
            break;
        }
    }
    if !closed {
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(conn.read(&mut probe_reply).unwrap_or(0), 0);
    }
    assert!(
        total_sent >= 1024,
        "expected deterministic drain >= 1024 bytes, stopped at {total_sent}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end VMess strict and legacy authenticatedLength roundtrip and mismatch test"
)]
fn vmess_strict_authenticated_length_roundtrip_and_mismatch() {
    assert!(BodyOptions::from_wire_option(0x01 | 0x04 | 0x10 | 0x20, WireSecurity::Aes128Gcm, false).is_err());
    assert!(BodyOptions::from_wire_option(0x01 | 0x20, WireSecurity::Zero, false).is_err());

    let dir = TempDirGuard::new("strict");
    let echo = EchoTcpServer::start();

    let vm_port = free_v4_port();
    let srv_cfg = json!({
        "inbound": [{
            "tag": "vm-in",
            "protocol": "vmess",
            "listen": { "address": "127.0.0.1", "port": vm_port },
            "settings": { "users": [{ "uuid": TEST_UUID }] }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    })
    .to_string();
    let _srv = start_core(&srv_cfg, &dir.0);

    let socks_strict = free_v4_port();
    let socks_legacy = free_v4_port();
    let cli_cfg = json!({
        "inbound": [
            { "tag": "in-strict", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_strict }, "settings": { "udpRelay": false } },
            { "tag": "in-legacy", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": socks_legacy }, "settings": { "udpRelay": false } }
        ],
        "outbound": [
            {
                "tag": "out-strict", "protocol": "vmess",
                "server": { "address": "127.0.0.1", "port": vm_port },
                "settings": { "uuid": TEST_UUID, "cipher": "aes-128-gcm", "authenticatedLength": "strict" }
            },
            {
                "tag": "out-legacy", "protocol": "vmess",
                "server": { "address": "127.0.0.1", "port": vm_port },
                "settings": { "uuid": TEST_UUID, "cipher": "aes-128-gcm", "authenticatedLength": "legacy" }
            }
        ],
        "route": {
            "rules": [
                { "when": { "inbound": ["in-strict"] }, "action": { "type": "route", "outbound": "out-strict" } },
                { "when": { "inbound": ["in-legacy"] }, "action": { "type": "route", "outbound": "out-legacy" } }
            ],
            "final": "out-strict"
        }
    })
    .to_string();
    let _cli = start_core(&cli_cfg, &dir.0);

    // Positive multi-chunk > 128 KiB strict <-> Weneed and legacy <-> Weneed echoes.
    let payload: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from((i * 31 + 7) & 0xff).unwrap())
        .collect();
    for socks_port in [socks_strict, socks_legacy] {
        let mut s = socks5_tcp_connect(socks_port, Ipv4Addr::LOCALHOST, echo.port);
        let mut write_clone = s.try_clone().unwrap();
        let send_data = payload.clone();
        let writer = thread::spawn(move || {
            write_clone.write_all(&send_data).unwrap();
            let _ = write_clone.flush();
        });
        let mut echoed = vec![0u8; payload.len()];
        s.read_exact(&mut echoed).unwrap();
        writer.join().unwrap();
        assert_eq!(echoed, payload);
    }

    // Negative mismatch: header claims Legacy (0x10) while body frames use Strict (0x20) KDF/nonce
    // (and vice versa). Weneed server must fail-fast at chunk AEAD authentication without echoing.
    let now_secs = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let dst = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port);
    for (idx, (hdr_mode, body_mode)) in [
        (VmessAuthLengthMode::Legacy, VmessAuthLengthMode::Strict),
        (VmessAuthLengthMode::Strict, VmessAuthLengthMode::Legacy),
    ]
    .into_iter()
    .enumerate()
    {
        let tag = u8::try_from(idx + 1).unwrap();
        let mat = SessionMaterial {
            request_key: [0x30 + tag; 16],
            request_iv: [0x40 + tag; 16],
            response_header: 0x50 + tag,
            timestamp: now_secs,
            auth_id_random: [0x60 + tag; 4],
            connection_nonce: [0x70 + tag; 8],
            instruction_padding_length: 0,
            instruction_padding: [0u8; 15],
        };
        let (hdr, _, _) = ClientSession::from_material_configured(
            TEST_UUID_BYTES,
            WireSecurity::Aes128Gcm,
            Command::Tcp,
            true,
            hdr_mode,
            Some(&dst),
            mat,
        )
        .unwrap()
        .into_parts();
        let (_, mut enc, _) = ClientSession::from_material_configured(
            TEST_UUID_BYTES,
            WireSecurity::Aes128Gcm,
            Command::Tcp,
            true,
            body_mode,
            Some(&dst),
            mat,
        )
        .unwrap()
        .into_parts();
        let frame = enc.encode_stream(b"mismatched-auth-len").unwrap();
        let mut raw = TcpStream::connect((Ipv4Addr::LOCALHOST, vm_port)).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        raw.write_all(&hdr).unwrap();
        raw.write_all(&frame).unwrap();
        raw.flush().unwrap();
        let mut buf = [0u8; 64];
        match raw.read(&mut buf) {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("unexpected data ({n} bytes) returned on auth_len mismatch"),
        }
    }
}

#[cfg(feature = "tun-tcp")]
#[test]
fn vmess_packet_addr_domain_without_fake_ip() {
    let dir = TempDirGuard::new("packet-addr");
    let udp_echo = EchoUdpServer::start();

    let vm_port = free_v4_port();
    let cli_udp_port = crate::test_ports::free_v4_udp_port();

    let srv_cfg = json!({
        "dns": {
            "resolvers": [
                { "tag": "hosts", "type": "hosts", "settings": { "entries": { "udp-c217.test": ["127.0.0.1"] } } }
            ],
            "final": "hosts"
        },
        "inbound": [{
            "tag": "vm-ws-in",
            "protocol": "vmess",
            "listen": { "address": "127.0.0.1", "port": vm_port },
            "settings": { "users": [{ "uuid": TEST_UUID }] },
            "transport": { "type": "ws", "settings": { "path": "/vm" } }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    })
    .to_string();
    let _srv = start_core(&srv_cfg, &dir.0);

    // The direct UDP listener forwards the domain target via `packetAddr`,
    // resolved through client's non-fakeIp hosts DNS (per local-resolution IP-lock contract).
    let cli_cfg = json!({
        "dns": {
            "resolvers": [
                { "tag": "hosts", "type": "hosts", "settings": { "entries": { "udp-c217.test": ["127.0.0.1"] } } }
            ],
            "final": "hosts"
        },
        "inbound": [{
            "tag": "direct-udp-in",
            "protocol": "direct",
            "listen": { "address": "127.0.0.1", "port": cli_udp_port, "networks": ["udp"] },
            "settings": {
                "overrideAddress": "udp-c217.test",
                "overridePort": udp_echo.port
            }
        }],
        "outbound": [{
            "tag": "vm-packet-addr",
            "protocol": "vmess",
            "server": { "address": "127.0.0.1", "port": vm_port },
            "settings": { "uuid": TEST_UUID, "udpEncoding": "packetAddr" },
            "transport": { "type": "ws", "settings": { "path": "/vm" } }
        }],
        "route": { "final": "vm-packet-addr" }
    })
    .to_string();
    let _cli = start_core(&cli_cfg, &dir.0);

    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let msg = b"packetAddr-domain-without-fakeIp-hello";
    sock.send_to(msg, (Ipv4Addr::LOCALHOST, cli_udp_port)).unwrap();
    let mut recv = [0u8; 256];
    let (n, _) = sock.recv_from(&mut recv).unwrap();
    assert_eq!(&recv[..n], msg);
    assert!(udp_echo.stats.hits.load(Ordering::Acquire) >= 1);
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
struct CarrierTestPki {
    ca: String,
    server_cert: String,
    server_key: String,
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
fn encode_test_pem(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;

    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
fn build_carrier_test_pki(sni: &str) -> CarrierTestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = encode_test_pem("CERTIFICATE", issuer.der().as_ref());

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(vec![sni.to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let srv_cert_pem = encode_test_pem("CERTIFICATE", leaf.der().as_ref());
    let srv_key_pem = encode_test_pem("PRIVATE KEY", &srv_key.serialize_der());
    CarrierTestPki {
        ca: ca_pem,
        server_cert: srv_cert_pem,
        server_key: srv_key_pem,
    }
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
struct W2wCarrierCase<'a> {
    is_udp_carrier: bool,
    srv_port: u16,
    srv_transport: serde_json::Value,
    srv_security: serde_json::Value,
    cli_transport: serde_json::Value,
    cli_security: serde_json::Value,
    ca_pem: Option<&'a str>,
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
fn verify_carrier_tcp_echo(label: &str, socks_port: u16, echo_port: u16) {
    // Interactive single-chunk TCP roundtrip without half-close (catches buffered gRPC/H2 writes)
    let mut probe_stream = socks5_tcp_connect(socks_port, Ipv4Addr::LOCALHOST, echo_port);
    let small_probe = format!("vmess-single-chunk-probe-{label}");
    probe_stream.write_all(small_probe.as_bytes()).unwrap();
    let _ = probe_stream.flush();
    let mut small_echoed = vec![0u8; small_probe.len()];
    probe_stream
        .read_exact(&mut small_echoed)
        .unwrap_or_else(|err| panic!("{label}: interactive TCP probe read_exact failed: {err:?}"));
    assert_eq!(small_echoed, small_probe.as_bytes(), "TCP probe echo mismatch on {label}");
    drop(probe_stream);

    // TCP roundtrip
    let payload: Vec<u8> = (0..32_768usize).map(|i| u8::try_from((i * 17 + 3) & 0xff).unwrap()).collect();
    let mut s = socks5_tcp_connect(socks_port, Ipv4Addr::LOCALHOST, echo_port);
    let mut write_clone = s.try_clone().unwrap();
    let send_data = payload.clone();
    let writer = thread::spawn(move || {
        write_clone.write_all(&send_data).unwrap();
        let _ = write_clone.flush();
    });
    let mut echoed = vec![0u8; payload.len()];
    s.read_exact(&mut echoed)
        .unwrap_or_else(|err| panic!("{label}: TCP read_exact failed: {err:?}"));
    writer.join().unwrap();
    assert_eq!(echoed, payload, "TCP echo mismatch on {label}");
    drop(s);
}

#[cfg(all(
    feature = "tun-tcp",
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
fn verify_carrier_udp_echo(
    label: &str,
    cli: &CoreInstance,
    udp_in_port: u16,
    udp_echo: &EchoUdpServer,
) {
    let relay = SocketAddr::from((Ipv4Addr::LOCALHOST, udp_in_port));
    let control = cli.control();
    let drivers = || control.native_raw_socks_snapshot().unwrap().mkcp;
    let before = drivers();
    // Only mKCP gets one independent probe on silence. Both share the original 5s limit.
    let retry_after = before.map(|_| Duration::from_secs(1));
    let mut sources = Vec::with_capacity(2);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = std::time::Instant::now();
    let budget = Duration::from_secs(5);
    let result = rt.block_on(async {
        tokio::time::timeout_at(
            (started + budget).into(),
            probe_udp_first_packet(
                relay,
                &format!("vmess-carrier-udp-{label}"),
                retry_after,
                &mut sources,
            ),
        )
        .await
    });
    let elapsed = started.elapsed();
    let after = drivers();
    let diag = || format!(
        "{label}: relay={relay}, sources={sources:?}, elapsed={elapsed:?}, echo_port={}, \
         echo={:?}, worker_exited={}, mKCP before={before:?}, after={after:?}",
        udp_echo.port,
        udp_echo.stats,
        udp_echo.join.as_ref().is_none_or(thread::JoinHandle::is_finished)
    );
    assert!(
        matches!(result, Ok(Ok(()))) && elapsed <= budget,
        "UDP roundtrip failed: {result:?}, {}",
        diag()
    );
    assert!(
        udp_echo.stats.hits.load(Ordering::Acquire) > 0 && udp_echo.stats.failure.get().is_none(),
        "UDP echo worker failed: {}",
        diag()
    );
    if let Some(start) = before {
        let end = after.expect("mKCP driver monitor disappeared");
        assert!(
            end.started > start.started
                && end.failed == start.failed
                && end.path_revoked == start.path_revoked
                && end.aborted == start.aborted
                && end.panicked == start.panicked,
            "mKCP UDP driver failure: {}",
            diag()
        );
    }
    if sources.len() > 1 {
        eprintln!("UDP first-packet probe required a second session: {}", diag());
    }
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
fn run_w2w_carrier_roundtrip(label: &str, case: &W2wCarrierCase<'_>) {
    let dir = TempDirGuard::new(label);
    if let Some(ca) = case.ca_pem {
        std::fs::write(dir.0.join("ca.crt"), ca).unwrap();
    }
    let tcp_echo = EchoTcpServer::start();

    let srv_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "vm-in",
            "protocol": "vmess",
            "listen": { "address": "127.0.0.1", "port": case.srv_port },
            "settings": { "users": [{ "uuid": TEST_UUID }] },
            "transport": &case.srv_transport,
            "security": &case.srv_security
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    })
    .to_string();
    let prepared = prepare_core(&srv_cfg, &dir.0);
    // These carriers require a UDP listener even for a TCP payload. Without
    // tun-tcp, the native runtime must reject that listener during preparation.
    #[cfg(not(feature = "tun-tcp"))]
    if case.is_udp_carrier {
        assert!(
            matches!(
                prepared,
                Err(crate::CorePrepareError::NativeRawSocks(
                    crate::CoreNativeRawSocksPrepareError::Unsupported(
                        "direct UDP inbound requires tun-tcp feature"
                    )
                ))
            ),
            "{label}: unexpected UDP listener admission"
        );
        return;
    }
    let _srv = prepared.unwrap().start().unwrap();
    if case.is_udp_carrier {
        // QUIC/mKCP bind asynchronously without TCP accept readiness; brief yield avoids cold packet loss.
        thread::sleep(Duration::from_millis(80));
    }

    let socks_port = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let udp_echo = EchoUdpServer::start();
    #[cfg(feature = "tun-tcp")]
    let udp_in_port = crate::test_ports::free_v4_udp_port();
    let inbounds = [
        json!({
            "tag": "socks-in",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": socks_port },
            "settings": { "versions": ["5"], "udpRelay": false }
        }),
        #[cfg(feature = "tun-tcp")]
        json!({
            "tag": "udp-in",
            "protocol": "direct",
            "listen": { "address": "127.0.0.1", "port": udp_in_port, "networks": ["udp"] },
            "settings": {
                "overrideAddress": "127.0.0.1",
                "overridePort": udp_echo.port,
                "udpTimeoutSecs": 5
            }
        }),
    ];
    let cli_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": inbounds,
        "outbound": [{
            "tag": "vm-out",
            "protocol": "vmess",
            "server": { "address": "127.0.0.1", "port": case.srv_port },
            "settings": { "uuid": TEST_UUID, "cipher": "aes-128-gcm", "udpRelay": true },
            "transport": &case.cli_transport,
            "security": &case.cli_security
        }],
        "route": { "final": "vm-out" }
    })
    .to_string();
    let cli = start_core(&cli_cfg, &dir.0);

    verify_carrier_tcp_echo(label, socks_port, tcp_echo.port);

    #[cfg(feature = "tun-tcp")]
    verify_carrier_udp_echo(label, &cli, udp_in_port, &udp_echo);
    drop(cli);
}

#[cfg(all(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end VMess TCP/UDP roundtrip across HTTP/gRPC/xHTTP/mKCP/QUIC carriers"
)]
fn vmess_spawned_and_udp_inbound_carriers_tcp_udp_roundtrip() {
    const SNI: &str = "vmess.c217.test";
    let pki = build_carrier_test_pki(SNI);
    let tls_in = |alpn: &[&str]| {
        json!({
            "type": "tls",
            "settings": {
                "minVersion": "1.3",
                "sessionTickets": false,
                "certificates": [{ "cert": pki.server_cert, "key": pki.server_key }],
                "alpn": alpn
            }
        })
    };
    let tls_out = |alpn: &[&str]| {
        json!({
            "type": "tls",
            "settings": {
                "minVersion": "1.3",
                "sessionTickets": false,
                "serverName": SNI,
                "alpn": alpn,
                "trust": { "caCertFiles": ["ca.crt"] },
                "trustAutoReload": false
            }
        })
    };

    run_w2w_carrier_roundtrip("http-h2", &W2wCarrierCase {
        is_udp_carrier: false,
        srv_port: free_v4_port(),
        srv_transport: json!({ "type": "http", "settings": { "host": SNI, "path": "/h", "httpVersions": ["h2"] } }),
        srv_security: tls_in(&["h2"]),
        cli_transport: json!({ "type": "http", "settings": { "host": SNI, "path": "/h", "httpVersion": "h2" } }),
        cli_security: tls_out(&["h2"]),
        ca_pem: Some(&pki.ca),
    });
    run_w2w_carrier_roundtrip("grpc-gun", &W2wCarrierCase {
        is_udp_carrier: false,
        srv_port: free_v4_port(),
        srv_transport: json!({ "type": "grpc", "settings": { "serviceName": "VmGrpc" } }),
        srv_security: tls_in(&["h2"]),
        cli_transport: json!({ "type": "grpc", "settings": { "serviceName": "VmGrpc", "multiMode": false } }),
        cli_security: tls_out(&["h2"]),
        ca_pem: Some(&pki.ca),
    });
    run_w2w_carrier_roundtrip("grpc-multi", &W2wCarrierCase {
        is_udp_carrier: false,
        srv_port: free_v4_port(),
        srv_transport: json!({ "type": "grpc", "settings": { "serviceName": "VmGrpc" } }),
        srv_security: tls_in(&["h2"]),
        cli_transport: json!({ "type": "grpc", "settings": { "serviceName": "VmGrpc", "multiMode": true } }),
        cli_security: tls_out(&["h2"]),
        ca_pem: Some(&pki.ca),
    });
    run_w2w_carrier_roundtrip("xhttp-h2", &W2wCarrierCase {
        is_udp_carrier: false,
        srv_port: free_v4_port(),
        srv_transport: json!({ "type": "xhttp", "settings": { "path": "/xh2", "httpVersions": ["h2"] } }),
        srv_security: tls_in(&["h2"]),
        cli_transport: json!({ "type": "xhttp", "settings": { "path": "/xh2", "mode": "auto", "httpVersion": "h2" } }),
        cli_security: tls_out(&["h2"]),
        ca_pem: Some(&pki.ca),
    });
    let xhttp_h3_port = crate::test_ports::free_v4_udp_port();
    run_w2w_carrier_roundtrip("xhttp-h3", &W2wCarrierCase {
        is_udp_carrier: true,
        srv_port: xhttp_h3_port,
        srv_transport: json!({ "type": "xhttp", "settings": { "path": "/xh3", "httpVersions": ["h3"] } }),
        srv_security: tls_in(&["h3"]),
        cli_transport: json!({ "type": "xhttp", "settings": { "path": "/xh3", "mode": "stream-one", "httpVersion": "h3" } }),
        cli_security: tls_out(&["h3"]),
        ca_pem: Some(&pki.ca),
    });
    let mkcp_port = crate::test_ports::free_v4_udp_port();
    run_w2w_carrier_roundtrip("mkcp", &W2wCarrierCase {
        is_udp_carrier: true,
        srv_port: mkcp_port,
        srv_transport: json!({ "type": "mkcp", "settings": { "seed": "mkcp-seed" } }),
        srv_security: json!({ "type": "none" }),
        cli_transport: json!({ "type": "mkcp", "settings": { "seed": "mkcp-seed" } }),
        cli_security: json!({ "type": "none" }),
        ca_pem: None,
    });
    let quic_port = crate::test_ports::free_v4_udp_port();
    run_w2w_carrier_roundtrip("quic", &W2wCarrierCase {
        is_udp_carrier: true,
        srv_port: quic_port,
        srv_transport: json!({ "type": "quic", "settings": { "packetEncryption": "aes-128-gcm", "key": "vmess-quic-key" } }),
        srv_security: tls_in(&["h2"]),
        cli_transport: json!({ "type": "quic", "settings": { "packetEncryption": "aes-128-gcm", "key": "vmess-quic-key" } }),
        cli_security: tls_out(&["h2"]),
        ca_pem: Some(&pki.ca),
    });

    // Regression for mKCP + muxCool + XUDP open-session shutdown (must not spin on ErrorKind::Interrupted).
    #[cfg(feature = "tun-tcp")]
    {
        let dir = TempDirGuard::new("mkcp-muxcool-xudp");
        let mkcp_mux_port = crate::test_ports::free_v4_udp_port();
        let socks_port = free_v4_port();
        let udp_in_port = crate::test_ports::free_v4_udp_port();
        let tcp_echo = EchoTcpServer::start();
        let udp_echo = EchoUdpServer::start();
        let srv_cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "vm-in",
                "protocol": "vmess",
                "listen": { "address": "127.0.0.1", "port": mkcp_mux_port },
                "settings": { "users": [{ "uuid": TEST_UUID }] },
                "transport": { "type": "mkcp", "settings": { "packetEncryption": "none" } },
                "security": { "type": "none" }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
        .to_string();
        let cli_cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": { "address": "127.0.0.1", "port": socks_port },
                    "settings": { "versions": ["5"], "udpRelay": false }
                },
                {
                    "tag": "udp-in",
                    "protocol": "direct",
                    "listen": { "address": "127.0.0.1", "port": udp_in_port, "networks": ["udp"] },
                    "settings": {
                        "overrideAddress": "127.0.0.1",
                        "overridePort": udp_echo.port,
                        "udpTimeoutSecs": 5
                    }
                }
            ],
            "outbound": [{
                "tag": "vm-out",
                "protocol": "vmess",
                "server": { "address": "127.0.0.1", "port": mkcp_mux_port },
                "settings": {
                    "uuid": TEST_UUID,
                    "cipher": "aes-128-gcm",
                    "udpRelay": true,
                    "udpEncoding": "xudp",
                    "xudpMux": { "enabled": true }
                },
                "multiplex": { "enabled": true, "protocol": "muxCool" },
                "transport": { "type": "mkcp", "settings": { "packetEncryption": "none" } },
                "security": { "type": "none" }
            }],
            "route": { "final": "vm-out" }
        })
        .to_string();
        let srv = start_core(&srv_cfg, &dir.0);
        thread::sleep(Duration::from_millis(80));
        let cli = start_core(&cli_cfg, &dir.0);

        let mut s = socks5_tcp_connect(socks_port, Ipv4Addr::LOCALHOST, tcp_echo.port);
        let msg = b"mkcp-muxcool-tcp";
        s.write_all(msg).unwrap();
        let _ = s.flush();
        let mut echoed = [0u8; 16];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, msg);
        drop(s);

        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let umsg = b"mkcp-muxcool-xudp";
        sock.send_to(umsg, (Ipv4Addr::LOCALHOST, udp_in_port)).unwrap();
        let mut recv = [0u8; 128];
        let (n, _) = sock.recv_from(&mut recv).unwrap();
        assert_eq!(&recv[..n], umsg);

        // Shut down the server while client + active XUDP session are still open.
        let rep = srv.shutdown().unwrap();
        assert!(rep.is_clean(), "mkcp muxCool server shutdown not clean: {rep:?}");
        assert!(!rep.shutdown_bound_exceeded());
        drop(cli);
    }
}
