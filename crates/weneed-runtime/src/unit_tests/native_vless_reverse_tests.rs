#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64ct::{Base64UrlUnpadded, Encoding};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use weneed_config_adapter::{CertKeyType, NativeLifecyclePlan, load_core_config_json_at};
use weneed_routing_core::FirstAddress;

use crate::cert_crypto::{
    DerReader, ManagedSigningKey, SanEntry, der_integer_unsigned, der_seq_vecs, der_tlv,
    format_rfc3339_secs, now_unix_secs, pem_encode, sign_local_ca_leaf, validate_and_load_local_ca,
};
use crate::vless_reverse::{
    CONTROL_SESSION_ID, ControlMessage, ControlState, DrainTrigger, MAX_MUX_TCP_CHUNK,
    MAX_SUBSTREAMS_PER_WORKER, MUX_OPT_DATA, MuxAddr, MuxFrame, MuxNet, MuxSourcePair, MuxStatus,
    MuxTarget, WorkerPoolLedger, WorkerState, decode_control_message, decode_mux_frame,
    effective_drain_timeout, encode_control_message, encode_mux_frame, encode_tcp_data_chunks,
};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstanceBuilder,
    CoreReloadHost, CoreReloadOptions, CoreSocksExecutionMode, CoreVlessClientConfig,
    PlatformNetwork, PlatformNetworkCoverage, PreparedCorePlan, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("weneed-181-{tag}-{pid}-{nanos}-{n}"));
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

fn free_udp_v4_port() -> u16 {
    crate::test_ports::free_v4_udp_port()
}

fn default_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let hs = SocksHandshakePolicy::new(Duration::from_secs(6), poll).unwrap();
    let ss = SocksSessionPolicy::new(hs, Duration::from_secs(8), poll).unwrap();
    let lp = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), ss).unwrap();
    CoreHostPolicy::new(32, lp, poll, poll, Duration::from_secs(10)).unwrap()
}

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

fn prepare_native_core_plan(
    cfg_json: &str,
    dir: &Path,
    vless_client: Option<CoreVlessClientConfig>,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan), crate::CorePrepareError> {
    let plan = load_core_config_json_at(cfg_json, dir)
        .unwrap_or_else(|err| panic!("config parse failed: {err}\ncfg:\n{cfg_json}"));
    let lifecycle = plan.lifecycle();
    let prep = if plan.dns().is_some() {
        let mut builder = ConfiguredCoreInstanceBuilder::new(
            plan,
            FirstAddress,
            default_platform(),
            test_policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
        if let Some(client) = vless_client {
            builder = builder.with_vless_client(client);
        }
        builder.prepare()?
    } else {
        let mut builder =
            CoreInstanceBuilder::new(plan, NoDns, FirstAddress, default_platform(), test_policy())
                .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental);
        if let Some(client) = vless_client {
            builder = builder.with_vless_client(client);
        }
        builder.prepare()?
    };
    Ok((prep, lifecycle))
}

fn try_start_native_core_with_client(
    cfg_json: &str,
    dir: &Path,
    vless_client: Option<CoreVlessClientConfig>,
) -> Result<crate::CoreInstance, String> {
    let (prep, _) =
        prepare_native_core_plan(cfg_json, dir, vless_client).map_err(|e| format!("{e:?}"))?;
    prep.start().map_err(|e| format!("{e:?}"))
}

fn start_native_core_with_client(
    cfg_json: &str,
    dir: &Path,
    vless_client: Option<CoreVlessClientConfig>,
) -> crate::CoreInstance {
    let (prep, _) = prepare_native_core_plan(cfg_json, dir, vless_client).unwrap();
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
            .name("reverse-tcp-echo".to_owned())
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

struct EchoUdpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .name("reverse-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            let _ = sock.send_to(&buf[..n], peer);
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
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_open_tcp(socks_port: u16, target_port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth)
        .map_err(|e| io::Error::new(e.kind(), format!("socks auth read: {e}")))?;
    if auth != [0x05, 0x00] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "socks auth failed"));
    }
    let port_be = target_port.to_be_bytes();
    let req = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]];
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)
        .map_err(|e| io::Error::new(e.kind(), format!("socks rep read: {e}")))?;
    if rep[1] != 0x00 {
        return Err(io::Error::other(format!("socks connect rejected: {}", rep[1])));
    }
    Ok(s)
}

fn socks5_echo_with_retry(
    socks_port: u16,
    target_port: u16,
    payload: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match (|| -> io::Result<()> {
            let mut s = socks5_open_tcp(socks_port, target_port)?;
            s.write_all(payload)?;
            s.flush()?;
            let mut got = vec![0u8; payload.len()];
            s.read_exact(&mut got)
                .map_err(|e| io::Error::new(e.kind(), format!("socks echo read: {e}")))?;
            if got != payload {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "echo mismatch"));
            }
            Ok(())
        })() {
            Ok(()) => return Ok(()),
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(60));
            }
            Err(err) => return Err(err),
        }
    }
}

fn http_exchange(port: u16, req_bytes: &[u8]) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req_bytes).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF before HTTP headers");
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap();
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < cl {
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF before HTTP body");
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    (status, head, body)
}

fn build_local_ca_and_leaf(
    server_dns: &str,
) -> (CertificateDer<'static>, String, String, String) {
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let key_hash = {
        let spki = ca_key.spki_der();
        let mut r = DerReader::new(&spki);
        let body = r.expect_tag(0x30).unwrap();
        let mut inner = DerReader::new(body);
        let _ = inner.read_tlv().unwrap();
        let bs = inner.expect_tag(0x03).unwrap();
        digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, &bs[1..])
            .as_ref()
            .to_vec()
    };
    let format_gt = |secs: u64| -> String {
        format_rfc3339_secs(secs)
            .chars()
            .filter(|&c| c.is_ascii_digit() || c == 'Z')
            .collect()
    };
    let mut serial = [0u8; 8];
    serial[0] = 0x22;
    serial[7] = 0x07;
    let now = now_unix_secs();
    let validity = der_seq_vecs(&[
        der_tlv(0x18, format_gt(now.saturating_sub(120)).as_bytes()),
        der_tlv(0x18, format_gt(now + 10 * 86_400).as_bytes()),
    ]);
    let name = der_seq_vecs(&[der_tlv(
        0x31,
        &der_seq_vecs(&[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, b"VLESS Reverse Test CA"),
        ]),
    )]);
    let bc_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x13]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq_vecs(&[vec![0x01, 0x01, 0xFF]])),
    ]);
    let ku_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x86])),
    ]);
    let ski_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0E]),
        der_tlv(0x04, &der_tlv(0x04, &key_hash)),
    ]);
    let exts = der_tlv(0xA3, &der_seq_vecs(&[bc_ext, ku_ext, ski_ext]));
    let sig_alg = ca_key.x509_sig_alg_der();
    let tbs = der_seq_vecs(&[
        der_tlv(0xA0, &der_integer_unsigned(&[2])),
        der_integer_unsigned(&serial),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        ca_key.spki_der(),
        exts,
    ]);
    let sig = ca_key.sign_x509(&tbs).unwrap();
    let mut bs_body = Vec::with_capacity(1 + sig.len());
    bs_body.push(0);
    bs_body.extend_from_slice(&sig);
    let ca_der = CertificateDer::from(der_seq_vecs(&[tbs, sig_alg, der_tlv(0x03, &bs_body)]));
    let ca_pem = pem_encode("CERTIFICATE", ca_der.as_ref());
    let ca_key_pem = ca_key.pem_str().to_owned();
    let validated_ca = validate_and_load_local_ca(&ca_pem, &ca_key_pem).unwrap();
    let (leaf_der, leaf_key) = sign_local_ca_leaf(
        &validated_ca,
        server_dns,
        86_400,
        CertKeyType::P256,
        &[
            SanEntry::Dns(server_dns.to_owned()),
            SanEntry::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ],
    )
    .unwrap();
    let leaf_cert_pem = format!("{}{ca_pem}", pem_encode("CERTIFICATE", leaf_der.as_ref()));
    let leaf_key_pem = leaf_key.pem_str().to_owned();
    (ca_der, ca_pem, leaf_cert_pem, leaf_key_pem)
}

#[test]
fn reverse_mux_and_control_wire_vectors() {
    let target = MuxTarget {
        net: MuxNet::Udp,
        port: 443,
        addr: MuxAddr::Ipv6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
        ]),
    };
    let pair = MuxSourcePair::paired(
        Some("[2001:db8::1]:51000".parse().unwrap()),
        Some("[2001:db8::2]:443".parse().unwrap()),
        MuxNet::Udp,
    )
    .unwrap();
    let frame = MuxFrame {
        session_id: 9,
        status: MuxStatus::New,
        opt: MUX_OPT_DATA,
        target: Some(target),
        endpoints: Some(pair),
        payload: Some(b"ipv6-mux-dgram".to_vec()),
    };
    let raw = encode_mux_frame(&frame).unwrap();
    let (dec, used) = decode_mux_frame(&raw).unwrap();
    assert_eq!(used, raw.len());
    assert_eq!(dec, frame);

    let chunks_raw = encode_tcp_data_chunks(11, &vec![0x7Eu8; 17_000]).unwrap();
    let mut off = 0usize;
    let mut chunk_count = 0usize;
    while off < chunks_raw.len() {
        let (f, n) = decode_mux_frame(&chunks_raw[off..]).unwrap();
        off += n;
        assert!(f.payload.unwrap().len() <= MAX_MUX_TCP_CHUNK);
        chunk_count += 1;
    }
    assert_eq!(chunk_count, 3);

    let ctrl_wire = encode_control_message(ControlState::Active).unwrap();
    assert!(ctrl_wire.windows(2).any(|w| w == [0x9a, 0x06]));
    let ctrl = decode_control_message(&ctrl_wire).unwrap();
    assert_eq!(ctrl, ControlMessage { state: ControlState::Active, random: ctrl.random.clone() });
    assert!((1..=64).contains(&ctrl.random.len()));

    let mut ledger = WorkerPoolLedger::new(1, 1);
    let w1 = ledger.register_active();
    for _ in 0..MAX_SUBSTREAMS_PER_WORKER {
        let (id, _) = ledger.select_active().unwrap();
        assert_eq!(id, w1);
        ledger.substream_ended(id);
    }
    assert_eq!(ledger.state_of(w1), Some(WorkerState::DrainPending));
    let w2 = ledger.register_active();
    let d1 = ledger.begin_drain(w1);
    assert!(d1.transitioned && d1.evicted_oldest.is_empty());
    let d2 = ledger.begin_drain(w2);
    assert_eq!(d2.evicted_oldest, vec![w1]);

    assert_ne!(CONTROL_SESSION_ID, 0);
    assert_eq!(
        effective_drain_timeout(20, DrainTrigger::Reload { reload_drain_secs: 7 }),
        Duration::from_secs(7)
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end reverse portal/bridge TCP, UDP, UUID isolation, and cascade-kick test"
)]
fn reverse_portal_bridge_e2e_tcp_udp_and_uuid_isolation() {
    let dir = TempDirGuard::new("portal-bridge-e2e");
    let tcp_echo = EchoTcpServer::start();
    let udp_echo = EchoUdpServer::start();

    let forward_uuid = "11111111-1111-4111-8111-111111111111";
    let reverse_uuid = "22222222-2222-4222-8222-222222222222";
    let api_secret = "reverse-api-secret-0123456789";

    let (portal, bridge, portal_vless_port, portal_socks_port, portal_udp_port, portal_api_port) = {
        let mut started = None;
        for attempt in 0..16 {
            let portal_vless_port = free_v4_port();
            let portal_socks_port = free_v4_port();
            let portal_udp_port = free_udp_v4_port();
            let portal_api_port = free_v4_port();
            if portal_vless_port == portal_socks_port
                || portal_vless_port == portal_api_port
                || portal_socks_port == portal_api_port
            {
                continue;
            }

            let portal_cfg = format!(
                r#"{{
                    "general": {{
                        "schema": {{"major": 1, "minor": 0}},
                        "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 2, "reloadDrainSecs": 1}},
                        "api": {{
                            "enabled": true,
                            "secret": "{api_secret}",
                            "protocols": ["weneedHttp"],
                            "listen": {{"address": "127.0.0.1", "port": {portal_api_port}}}
                        }}
                    }},
                    "inbound": [
                        {{
                            "tag": "portal-vless",
                            "protocol": "vless",
                            "listen": {{"address": "127.0.0.1", "port": {portal_vless_port}, "networks": ["tcp"]}},
                            "settings": {{
                                "udpRelay": true,
                                "users": [
                                    {{"uuid": "{forward_uuid}", "name": "fwd-user"}},
                                    {{"uuid": "{reverse_uuid}", "name": "rev-user"}}
                                ]
                            }}
                        }},
                        {{
                            "tag": "portal-socks",
                            "protocol": "socks",
                            "listen": {{"address": "127.0.0.1", "port": {portal_socks_port}}},
                            "settings": {{"versions": ["5"], "udpRelay": false}}
                        }},
                        {{
                            "tag": "portal-udp",
                            "protocol": "direct",
                            "listen": {{"address": "127.0.0.1", "port": {portal_udp_port}, "networks": ["udp"]}},
                            "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {}, "udpTimeoutSecs": 5}}
                        }}
                    ],
                    "outbound": [
                        {{
                            "tag": "rev-out",
                            "protocol": "vlessReverse",
                            "settings": {{
                                "inbound": "portal-vless",
                                "users": ["{reverse_uuid}"],
                                "tcpRelay": true,
                                "udpRelay": true,
                                "maxWorkers": 4,
                                "maxDrainingWorkers": 2,
                                "drainTimeoutSecs": 2
                            }}
                        }}
                    ],
                    "route": {{"final": "rev-out"}}
                }}"#,
                udp_echo.port
            );

            let bridge_cfg = format!(
                r#"{{
                    "general": {{
                        "schema": {{"major": 1, "minor": 0}},
                        "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 2, "reloadDrainSecs": 1}}
                    }},
                    "inbound": [
                        {{
                            "tag": "rev-in",
                            "protocol": "vlessReverse",
                            "settings": {{
                                "outbound": "to-portal",
                                "minWorkers": 2,
                                "maxWorkers": 4,
                                "maxDrainingWorkers": 2,
                                "drainTimeoutSecs": 2,
                                "reconnectIntervalSecs": 1
                            }}
                        }}
                    ],
                    "outbound": [
                        {{
                            "tag": "to-portal",
                            "protocol": "vless",
                            "server": {{"address": "127.0.0.1", "port": {portal_vless_port}}},
                            "settings": {{"uuid": "{reverse_uuid}"}}
                        }},
                        {{
                            "tag": "direct",
                            "protocol": "direct"
                        }}
                    ],
                    "route": {{"final": "direct"}}
                }}"#
            );

            #[cfg(not(feature = "tun-tcp"))]
            let portal_cfg = {
                let mut config: serde_json::Value = serde_json::from_str(&portal_cfg).unwrap();
                let unsupported = prepare_native_core_plan(&portal_cfg, &dir.0, None).unwrap_err();
                assert!(matches!(unsupported, crate::CorePrepareError::NativeRawSocks(crate::CoreNativeRawSocksPrepareError::Unsupported("direct UDP inbound requires tun-tcp feature"))));
                config["inbound"].as_array_mut().unwrap().retain(|entry| entry["tag"] != "portal-udp");
                config.to_string()
            };
            let portal = match try_start_native_core_with_client(&portal_cfg, &dir.0, None) {
                Ok(portal) => portal,
                Err(err)
                    if (err.contains("PermissionDenied") || err.contains("AddrInUse"))
                        && attempt < 15 =>
                {
                    continue;
                }
                Err(err) => panic!("failed to start portal core: {err}"),
            };
            let bridge = match try_start_native_core_with_client(&bridge_cfg, &dir.0, None) {
                Ok(bridge) => bridge,
                Err(err)
                    if (err.contains("PermissionDenied") || err.contains("AddrInUse"))
                        && attempt < 15 =>
                {
                    let _ = portal.shutdown();
                    continue;
                }
                Err(err) => panic!("failed to start bridge core: {err}"),
            };
            started = Some((
                portal,
                bridge,
                portal_vless_port,
                portal_socks_port,
                portal_udp_port,
                portal_api_port,
            ));
            break;
        }
        started.expect("exhausted portal+bridge bind retries")
    };

    // 1. E2E TCP relay (small + >8192 chunked payload).
    socks5_echo_with_retry(
        portal_socks_port,
        tcp_echo.port,
        b"vless-reverse-tcp-ok",
        Duration::from_secs(6),
    )
    .unwrap();
    let big_payload: Vec<u8> = (0..20_480).map(|i| u8::try_from(i % 251).unwrap()).collect();
    socks5_echo_with_retry(
        portal_socks_port,
        tcp_echo.port,
        &big_payload,
        Duration::from_secs(4),
    )
    .unwrap();

    // Keep the TCP, UUID and revocation checks active on minimal builds.
    #[cfg(not(feature = "tun-tcp"))]
    let _ = portal_udp_port;
    #[cfg(feature = "tun-tcp")]
    {
        let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp_client
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut got_udp = false;
        for _ in 0..5 {
            udp_client
                .send_to(b"vless-reverse-udp-ok", (Ipv4Addr::LOCALHOST, portal_udp_port))
                .unwrap();
            let mut rbuf = [0u8; 256];
            if let Ok((n, _)) = udp_client.recv_from(&mut rbuf)
                && &rbuf[..n] == b"vless-reverse-udp-ok"
            {
                got_udp = true;
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(got_udp, "reverse UDP relay failed to echo datagram");
    }

    // 3. Check forward/reverse UUID isolation on the wire in both directions.
    let parse_uuid = |s: &str| -> [u8; 16] {
        let hex: String = s.chars().filter(|c| *c != '-').collect();
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    };
    let fwd_id = parse_uuid(forward_uuid);
    let rev_id = parse_uuid(reverse_uuid);

    // 3a. Forward user attempting Command::Reverse must fail.
    {
        let mut raw = TcpStream::connect((Ipv4Addr::LOCALHOST, portal_vless_port)).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let acct = Arc::new(weneed_vless_session::Account::new(
            fwd_id,
            String::new(),
            0,
            String::new(),
        ));
        let req = weneed_vless_session::RequestMetadata::new(
            weneed_vless_wire::Command::Reverse,
            None,
            weneed_vless_wire::HeaderAddons::default(),
        );
        let sess = weneed_vless_session::OutboundSession::new(acct, req)
            .send_request(&mut raw)
            .unwrap();
        let _ = raw.flush();
        let res = sess.read_response(&mut raw);
        assert!(res.is_err(), "forward user must be rejected on Command::Reverse");
    }
    // 3b. Reverse-bound user attempting Command::Tcp must fail.
    {
        let mut raw = TcpStream::connect((Ipv4Addr::LOCALHOST, portal_vless_port)).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let acct = Arc::new(weneed_vless_session::Account::new(
            rev_id,
            String::new(),
            0,
            String::new(),
        ));
        let dest = weneed_vless_wire::Destination {
            address: weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: tcp_echo.port,
        };
        let req = weneed_vless_session::RequestMetadata::new(
            weneed_vless_wire::Command::Tcp,
            Some(dest),
            weneed_vless_wire::HeaderAddons::default(),
        );
        let sess = weneed_vless_session::OutboundSession::new(acct, req)
            .send_request(&mut raw)
            .unwrap();
        let _ = raw.flush();
        let res = sess.read_response(&mut raw);
        assert!(res.is_err(), "reverse user must be rejected on Command::Tcp");
    }

    // 4. API DELETE reverse user: 409 Conflict without cascade -> 200 + worker kick with cascade.
    let del_no_cascade = format!(
        "DELETE /api/v1/inbounds/portal-vless/users/{reverse_uuid} HTTP/1.1\r\n\
         Host: 127.0.0.1:{portal_api_port}\r\n\
         Authorization: Bearer {api_secret}\r\n\
         X-Weneed-Api: 1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let (st_conflict, _, _) = http_exchange(portal_api_port, del_no_cascade.as_bytes());
    assert_eq!(st_conflict, 409);

    let body_cascade = r#"{"cascade":true}"#;
    let del_cascade = format!(
        "DELETE /api/v1/inbounds/portal-vless/users/{reverse_uuid} HTTP/1.1\r\n\
         Host: 127.0.0.1:{portal_api_port}\r\n\
         Authorization: Bearer {api_secret}\r\n\
         X-Weneed-Api: 1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body_cascade}",
        body_cascade.len()
    );
    let (st_ok, _, ok_body) = http_exchange(portal_api_port, del_cascade.as_bytes());
    assert_eq!(st_ok, 200, "body: {}", String::from_utf8_lossy(&ok_body));
    let ok_s = String::from_utf8_lossy(&ok_body);
    assert!(ok_s.contains("kickedSessions"), "{ok_s}");

    // Active reverse pool workers were kicked and re-auth is revoked -> SOCKS via rev-out fails quickly.
    let post_kick = socks5_echo_with_retry(
        portal_socks_port,
        tcp_echo.port,
        b"should-fail",
        Duration::from_millis(600),
    );
    assert!(post_kick.is_err(), "revoked reverse user still relayed traffic");

    let r_portal = portal.shutdown().unwrap();
    let r_bridge = bridge.shutdown().unwrap();
    assert!(
        r_portal.cleanup_failures().is_empty(),
        "portal cleanup failures: {:?}",
        r_portal.cleanup_failures()
    );
    assert!(
        r_bridge.cleanup_failures().is_empty(),
        "bridge cleanup failures: {:?}",
        r_bridge.cleanup_failures()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end reverse TLS carrier and VLESS encryption Vision no-direct-bypass test"
)]
fn reverse_vision_and_vless_encryption_no_direct_bypass() {
    let dir = TempDirGuard::new("reverse-vision-enc");
    let tcp_echo = EchoTcpServer::start();

    // Build TLS-ClientHello-prefixed 24 KiB payload: if Vision entered 0x02 direct bypass
    // inside a Mux worker stream, raw Mux framing would corrupt or deadlock.
    let mut tls_like_payload = Vec::with_capacity(24_000);
    tls_like_payload.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x20]);
    for i in 5..24_000 {
        tls_like_payload.push(u8::try_from((i * 17) % 256).unwrap());
    }

    // --- Subcase A: TLS carrier (flow = "") ---
    {
        let (ca_der, ca_pem, leaf_cert_pem, leaf_key_pem) =
            build_local_ca_and_leaf("reverse.vision.test");
        let portal_vless_port = free_v4_port();
        let portal_socks_port = free_v4_port();
        let rev_uuid = "33333333-3333-4333-8333-333333333333";

        let portal_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{
                        "tag": "portal-vless",
                        "protocol": "vless",
                        "listen": {{"address": "127.0.0.1", "port": {portal_vless_port}, "networks": ["tcp"]}},
                        "settings": {{
                            "udpRelay": false,
                            "users": [{{"uuid": "{rev_uuid}", "name": "rev-vis", "flow": ""}}]
                        }},
                        "security": {{
                            "type": "tls",
                            "settings": {{
                                "certificates": [{{"cert": {cert}, "key": {key}}}]
                            }}
                        }}
                    }},
                    {{
                        "tag": "portal-socks",
                        "protocol": "socks",
                        "listen": {{"address": "127.0.0.1", "port": {portal_socks_port}}},
                        "settings": {{"versions": ["5"], "udpRelay": false}}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "rev-out",
                        "protocol": "vlessReverse",
                        "settings": {{
                            "inbound": "portal-vless",
                            "users": ["{rev_uuid}"]
                        }}
                    }}
                ],
                "route": {{"final": "rev-out"}}
            }}"#,
            cert = serde_json::to_string(&leaf_cert_pem).unwrap(),
            key = serde_json::to_string(&leaf_key_pem).unwrap(),
        );

        let bridge_cfg = format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "trust": {{"caCerts": [{ca}]}}
                }},
                "inbound": [
                    {{
                        "tag": "rev-in",
                        "protocol": "vlessReverse",
                        "settings": {{
                            "outbound": "to-portal",
                            "minWorkers": 1,
                            "maxWorkers": 2,
                            "drainTimeoutSecs": 1,
                            "reconnectIntervalSecs": 1
                        }}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "to-portal",
                        "protocol": "vless",
                        "server": {{"address": "127.0.0.1", "port": {portal_vless_port}}},
                        "settings": {{"uuid": "{rev_uuid}", "flow": ""}},
                        "security": {{"type": "tls", "settings": {{"serverName": "reverse.vision.test"}}}}
                    }},
                    {{"tag": "direct", "protocol": "direct"}}
                ],
                "route": {{"final": "direct"}}
            }}"#,
            ca = serde_json::to_string(&ca_pem).unwrap(),
        );

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let client_cfg = CoreVlessClientConfig::standard(Some(roots)).unwrap();

        let portal = start_native_core_with_client(&portal_cfg, &dir.0, None);
        let bridge = start_native_core_with_client(&bridge_cfg, &dir.0, Some(client_cfg));

        socks5_echo_with_retry(
            portal_socks_port,
            tcp_echo.port,
            &tls_like_payload,
            Duration::from_secs(8),
        )
        .unwrap();

        let portal_report = portal.shutdown().unwrap();
        let bridge_report = bridge.shutdown().unwrap();
        assert!(
            portal_report.cleanup_failures().is_empty(),
            "portal cleanup failures: {:?}",
            portal_report.cleanup_failures()
        );
        assert!(
            bridge_report.cleanup_failures().is_empty(),
            "bridge cleanup failures: {:?}",
            bridge_report.cleanup_failures()
        );
    }

    // --- Subcase B: VLESS Encryption (mlkem768x25519plus) + xtls-rprx-vision ---
    {
        let mut sk = [0u8; 32];
        SystemRandom::new().fill(&mut sk).unwrap();
        let pk = weneed_vless_encryption::x25519_public_key(&sk).unwrap();
        let sk_b64 = Base64UrlUnpadded::encode_string(&sk);
        let pk_b64 = Base64UrlUnpadded::encode_string(&pk);

        let portal_vless_port = free_v4_port();
        let portal_socks_port = free_v4_port();
        let rev_uuid = "44444444-4444-4444-8444-444444444444";

        let portal_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{
                        "tag": "portal-vless",
                        "protocol": "vless",
                        "listen": {{"address": "127.0.0.1", "port": {portal_vless_port}, "networks": ["tcp"]}},
                        "settings": {{
                            "udpRelay": false,
                            "decryption": {{
                                "scheme": "mlkem768x25519plus",
                                "mode": "native",
                                "privateKeys": ["{sk_b64}"],
                                "ticketSecs": 60
                            }},
                            "users": [{{"uuid": "{rev_uuid}", "name": "rev-enc", "flow": "vision"}}]
                        }}
                    }},
                    {{
                        "tag": "portal-socks",
                        "protocol": "socks",
                        "listen": {{"address": "127.0.0.1", "port": {portal_socks_port}}},
                        "settings": {{"versions": ["5"], "udpRelay": false}}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "rev-out",
                        "protocol": "vlessReverse",
                        "settings": {{
                            "inbound": "portal-vless",
                            "users": ["{rev_uuid}"]
                        }}
                    }}
                ],
                "route": {{"final": "rev-out"}}
            }}"#
        );

        let bridge_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{
                        "tag": "rev-in",
                        "protocol": "vlessReverse",
                        "settings": {{
                            "outbound": "to-portal",
                            "minWorkers": 1,
                            "maxWorkers": 2,
                            "drainTimeoutSecs": 1,
                            "reconnectIntervalSecs": 1
                        }}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "to-portal",
                        "protocol": "vless",
                        "server": {{"address": "127.0.0.1", "port": {portal_vless_port}}},
                        "settings": {{
                            "uuid": "{rev_uuid}",
                            "flow": "vision",
                            "encryption": {{
                                "scheme": "mlkem768x25519plus",
                                "mode": "native",
                                "rtt": "0rtt",
                                "publicKeys": ["{pk_b64}"]
                            }}
                        }}
                    }},
                    {{"tag": "direct", "protocol": "direct"}}
                ],
                "route": {{"final": "direct"}}
            }}"#
        );

        let portal = start_native_core_with_client(&portal_cfg, &dir.0, None);
        let bridge = start_native_core_with_client(&bridge_cfg, &dir.0, None);

        socks5_echo_with_retry(
            portal_socks_port,
            tcp_echo.port,
            &tls_like_payload,
            Duration::from_secs(8),
        )
        .unwrap();

        let portal_report = portal.shutdown().unwrap();
        let bridge_report = bridge.shutdown().unwrap();
        assert!(
            portal_report.cleanup_failures().is_empty(),
            "portal cleanup failures: {:?}",
            portal_report.cleanup_failures()
        );
        assert!(
            bridge_report.cleanup_failures().is_empty(),
            "bridge cleanup failures: {:?}",
            bridge_report.cleanup_failures()
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end reverse four-state drain, eviction, and hot-reload continuity test"
)]
fn reverse_four_state_drain_eviction_and_hot_reload_continuity() {
    let dir = TempDirGuard::new("reverse-hot-reload");
    let tcp_echo = EchoTcpServer::start();

    let portal_vless_port = free_v4_port();
    let portal_socks_1 = free_v4_port();
    let portal_socks_2 = free_v4_port();
    let keep_uuid = "55555555-5555-4555-8555-555555555555";
    let drop_uuid = "66666666-6666-4666-8666-666666666666";

    let make_portal_cfg = |socks_port: u16, include_drop: bool| -> String {
        let drop_user = if include_drop {
            format!(r#", {{"uuid": "{drop_uuid}", "name": "drop-u"}}"#)
        } else {
            String::new()
        };
        let drop_outbound = if include_drop {
            format!(
                r#", {{
                    "tag": "rev-drop",
                    "protocol": "vlessReverse",
                    "settings": {{
                        "inbound": "portal-vless",
                        "users": ["{drop_uuid}"],
                        "drainTimeoutSecs": 1
                    }}
                }}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 5}}
                }},
                "inbound": [
                    {{
                        "tag": "portal-vless",
                        "protocol": "vless",
                        "listen": {{"address": "127.0.0.1", "port": {portal_vless_port}, "networks": ["tcp"]}},
                        "settings": {{
                            "udpRelay": false,
                            "users": [{{"uuid": "{keep_uuid}", "name": "keep-u"}}{drop_user}]
                        }}
                    }},
                    {{
                        "tag": "portal-socks",
                        "protocol": "socks",
                        "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                        "settings": {{"versions": ["5"], "udpRelay": false}}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "rev-keep",
                        "protocol": "vlessReverse",
                        "settings": {{
                            "inbound": "portal-vless",
                            "users": ["{keep_uuid}"],
                            "maxWorkers": 4,
                            "maxDrainingWorkers": 2,
                            "drainTimeoutSecs": 5
                        }}
                    }}{drop_outbound}
                ],
                "route": {{"final": "rev-keep"}}
            }}"#
        )
    };

    let make_bridge_cfg = |include_drop: bool, extra_tag_suffix: &str| -> String {
        let drop_in = if include_drop {
            r#", {
                    "tag": "bridge-drop",
                    "protocol": "vlessReverse",
                    "settings": {
                        "outbound": "to-portal-drop",
                        "minWorkers": 1,
                        "maxWorkers": 2,
                        "drainTimeoutSecs": 1,
                        "reconnectIntervalSecs": 1
                    }
                }"#
        } else {
            ""
        };
        let drop_out = if include_drop {
            format!(
                r#", {{
                    "tag": "to-portal-drop",
                    "protocol": "vless",
                    "server": {{"address": "127.0.0.1", "port": {portal_vless_port}}},
                    "settings": {{"uuid": "{drop_uuid}"}}
                }}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 5}}
                }},
                "inbound": [
                    {{
                        "tag": "bridge-keep",
                        "protocol": "vlessReverse",
                        "settings": {{
                            "outbound": "to-portal-keep",
                            "minWorkers": 1,
                            "maxWorkers": 3,
                            "maxDrainingWorkers": 2,
                            "drainTimeoutSecs": 5,
                            "reconnectIntervalSecs": 1
                        }}
                    }}{drop_in}
                ],
                "outbound": [
                    {{
                        "tag": "to-portal-keep",
                        "protocol": "vless",
                        "server": {{"address": "127.0.0.1", "port": {portal_vless_port}}},
                        "settings": {{"uuid": "{keep_uuid}"}}
                    }}{drop_out},
                    {{
                        "tag": "direct{extra_tag_suffix}",
                        "protocol": "direct"
                    }}
                ],
                "route": {{"final": "direct{extra_tag_suffix}"}}
            }}"#
        )
    };

    let (p_prep, p_lc) =
        prepare_native_core_plan(&make_portal_cfg(portal_socks_1, true), &dir.0, None).unwrap();
    let mut portal_host = CoreReloadHost::new(p_prep.start().unwrap(), p_lc);

    let (b_prep, b_lc) =
        prepare_native_core_plan(&make_bridge_cfg(true, ""), &dir.0, None).unwrap();
    let mut bridge_host = CoreReloadHost::new(b_prep.start().unwrap(), b_lc);

    // Wait for bridge workers and open one long-lived TCP echo stream through portal_socks_1.
    socks5_echo_with_retry(
        portal_socks_1,
        tcp_echo.port,
        b"warmup\n",
        Duration::from_secs(6),
    )
    .unwrap();
    let mut live_stream = socks5_open_tcp(portal_socks_1, tcp_echo.port).unwrap();
    live_stream.write_all(b"ping-before-reload\n").unwrap();
    live_stream.flush().unwrap();
    let mut reader = BufReader::new(live_stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "ping-before-reload\n");

    // 1. Bridge reload removing bridge-drop while keeping bridge-keep identical:
    // the active reverse stream opened from Portal must continue seamlessly!
    bridge_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_native_core_plan(&make_bridge_cfg(false, "-v2"), &dir.0, None)
        })
        .unwrap();

    line.clear();
    live_stream.write_all(b"ping-after-bridge-reload\n").unwrap();
    live_stream.flush().unwrap();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "ping-after-bridge-reload\n");

    // 2. Portal reload with overlapping listener port (portal_vless_port stays identical,
    // rev-keep digest stays identical, rev-drop removed, portal_socks moved to portal_socks_2):
    // Note: portal_vless_port overlaps so old Portal stops & restarts on the SAME portal_vless_port,
    // while the pre-reserved unchanged rev-keep PortalPool stays alive across old.shutdown()!
    drop(reader);
    drop(live_stream);
    portal_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_native_core_plan(&make_portal_cfg(portal_socks_2, false), &dir.0, None)
        })
        .unwrap();

    socks5_echo_with_retry(
        portal_socks_2,
        tcp_echo.port,
        b"pong-after-portal-reload\n",
        Duration::from_secs(4),
    )
    .unwrap();

    let (_, portal_shutdown) = portal_host.shutdown_and_take_control();
    let (_, bridge_shutdown) = bridge_host.shutdown_and_take_control();
    let portal_report = portal_shutdown.unwrap().unwrap();
    let bridge_report = bridge_shutdown.unwrap().unwrap();
    assert!(
        portal_report.cleanup_failures().is_empty(),
        "portal reload host cleanup failures: {:?}",
        portal_report.cleanup_failures()
    );
    assert!(
        bridge_report.cleanup_failures().is_empty(),
        "bridge reload host cleanup failures: {:?}",
        bridge_report.cleanup_failures()
    );
}
