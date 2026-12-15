// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in local acceptance: one real packet owner, common routing, fixed peer,
//! all five supported protocol/transports, and exact physical token cancellation.
//! The packet link is in memory; no Windows source/platform qualification is claimed.
#[cfg(all(feature = "transport-ws", feature = "transport-grpc"))]
#[path = "mixed_transport_interop_tests.rs"]
mod mixed_transport_interop_tests;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use weneed_reality_server_flight::CancellationToken;
use crate::network_authority::*;
use crate::tun_core::PreparedTunCore;
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstanceBuilder,
    PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::{JoinHandle, JoinSet};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, TunTcpHandle, UdpDatagram};

const MTU: usize = 1500;
const IO: Duration = Duration::from_secs(12);
const PASSWORD: &str = "s18-local-only-password";
const UUID: &str = "c4f1f1c1-45f9-4cd1-b19c-b4e68dbab171";

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("local lifecycle acceptance forbids DNS"))
    }
}
fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(IO, poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(90), poll).unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, IO, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, IO).unwrap()
}
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .to_path_buf()
}
fn save(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_string_pretty(value).unwrap() + "\n").unwrap();
}
fn sha(data: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref())
}
fn hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in data {
        write!(out, "{b:02x}").unwrap();
    }
    out
}
fn v4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => panic!("IPv4 required"),
    }
}
fn reserve() -> TcpListener {
    crate::test_ports::reserve_v4_tcp().unwrap()
}

/// Independent application NICs attach to one in-memory packet device. An
/// application stopping its own NIC is a link departure, not a failure of the
/// shared Core device. Other backend errors remain visible to the DUT.
struct PacketHub {
    peers: Vec<(Ipv4Addr, Option<MemoryPacketIo>)>,
    next: usize,
}
impl PacketHub {
    fn new(count: u8) -> (Self, Vec<(SocketAddrV4, MemoryPacketIo)>) {
        let mut peers = Vec::new();
        let mut clients = Vec::new();
        for index in 1..=count {
            let address = Ipv4Addr::new(198, 18, 0, index);
            let (device, client) = MemoryPacketIo::pair(MTU, 64).unwrap();
            peers.push((address, Some(device)));
            clients.push((SocketAddrV4::new(address, 20000 + u16::from(index)), client));
        }
        (Self { peers, next: 0 }, clients)
    }
}
impl PacketIo for PacketHub {
    fn mtu(&self) -> usize {
        MTU
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        for _ in 0..self.peers.len() {
            let index = self.next;
            self.next = (self.next + 1) % self.peers.len();
            if let Some(device) = self.peers[index].1.as_mut() {
                match device.try_recv() {
                    Ok(Some(packet)) => return Ok(Some(packet)),
                    Ok(None) => {}
                    Err(error) if matches!(error.kind(), io::ErrorKind::UnexpectedEof) => {
                        self.peers[index].1 = None;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(None)
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let address = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let (_, device) = self
            .peers
            .iter_mut()
            .find(|(ip, _)| *ip == address)
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        if let Some(device) = device.as_mut() {
            match device.try_send(packet) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    fn close(&mut self) {
        for (_, device) in &mut self.peers {
            if let Some(device) = device {
                device.close();
            }
        }
    }
}
#[test]
fn packet_hub_single_peer_departure_preserves_unrelated_link_and_real_errors() {
    let (mut hub, mut clients) = PacketHub::new(2);
    let (first_source, mut first) = clients.remove(0);
    let (second_source, mut second) = clients.remove(0);
    first.close();
    assert!(hub.try_recv().unwrap().is_none());
    assert!(hub.peers[0].1.is_none());
    assert!(hub.peers[1].1.is_some());
    let packet = encode_udp_packet(
        &UdpDatagram {
            source: second_source.into(),
            destination: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234).into(),
            payload: b"live-independent-client".to_vec(),
        },
        MTU,
    )
    .unwrap();
    second.try_send(&packet).unwrap();
    assert_eq!(hub.try_recv().unwrap().unwrap(), packet);
    let reply = encode_udp_packet(
        &UdpDatagram {
            source: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234).into(),
            destination: second_source.into(),
            payload: b"live-reply".to_vec(),
        },
        MTU,
    )
    .unwrap();
    hub.try_send(&reply).unwrap();
    assert_eq!(second.try_recv().unwrap().unwrap(), reply);
    let retired = encode_udp_packet(
        &UdpDatagram {
            source: second_source.into(),
            destination: first_source.into(),
            payload: vec![],
        },
        MTU,
    )
    .unwrap();
    hub.try_send(&retired).unwrap();
    assert_eq!(
        hub.try_send(&[0; 3]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let unknown = encode_udp_packet(
        &UdpDatagram {
            source: second_source.into(),
            destination: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9).into(),
            payload: vec![],
        },
        MTU,
    )
    .unwrap();
    assert_eq!(
        hub.try_send(&unknown).unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
}
fn active(authority: &NetworkAuthority) -> BTreeSet<u64> {
    authority.test_active_lease_ids()
}
fn token(authority: &NetworkAuthority, id: u64) -> CancellationToken {
    authority.test_lease_cancellation_token(id).unwrap()
}
fn new_lease(authority: &NetworkAuthority, before: &BTreeSet<u64>) -> u64 {
    let ids: Vec<_> = active(authority).difference(before).copied().collect();
    assert_eq!(
        ids.len(),
        1,
        "sequential admission must add exactly one physical lease: {ids:?}"
    );
    ids[0]
}
struct Peer {
    child: Child,
    work: PathBuf,
}
impl Drop for Peer {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let killed = self.child.kill();
            let waited = self.child.wait();
            save(
                &self.work.join("PEER_DROP_CLEANUP.json"),
                &json!({"owner_drop_kill_requested":killed.is_ok(),"owner_waited":waited.is_ok(),"failure_unwind_or_normal":true,"DUT_forced_termination":false}),
            );
        }
    }
}
impl Peer {
    fn start(work: &Path) -> (Self, [u16; 3]) {
        let reference = root().join("reference");
        let binary = reference.join("bin/sing-box.exe");
        let version = Command::new(&binary).arg("version").output().unwrap();
        assert!(version.status.success());
        let version_text = String::from_utf8_lossy(&version.stdout);
        assert!(
            version_text.contains("1.14.4"),
            "fixed peer version: {version_text}"
        );
        fs::write(work.join("peer-version.stdout"), &version.stdout).unwrap();
        let assets = [
            "bin/sing-box.exe",
            "bin/libcronet.dll",
            "certs/ca.crt",
            "certs/anytls.test.crt",
            "certs/anytls.test.key",
        ];
        save(
            &work.join("PEER_INPUTS.json"),
            &json!(
                assets
                    .iter()
                    .map(|name| {
                        let bytes = fs::read(reference.join(name)).unwrap();
                        json!({"path":name,"bytes":bytes.len(),"sha256":sha(&bytes)})
                    })
                    .collect::<Vec<_>>()
            ),
        );
        let reservations = [reserve(), reserve(), reserve()];
        let ports = reservations
            .each_ref()
            .map(|r| r.local_addr().unwrap().port());
        let tls = json!({"enabled":true,"certificate_path":reference.join("certs/anytls.test.crt"),
            "key_path":reference.join("certs/anytls.test.key"),"min_version":"1.3","max_version":"1.3"});
        let config = json!({"log":{"level":"debug","timestamp":true},"inbounds":[
            {"type":"anytls","tag":"anytls","listen":"127.0.0.1","listen_port":ports[0],"users":[{"name":"test","password":PASSWORD}],"tls":tls},
            {"type":"trojan","tag":"trojan","listen":"127.0.0.1","listen_port":ports[1],"users":[{"name":"test","password":PASSWORD}],"tls":tls},
            {"type":"vmess","tag":"vmess","listen":"127.0.0.1","listen_port":ports[2],"users":[{"name":"test","uuid":UUID,"alterId":0}]}],
            "outbounds":[{"type":"direct","tag":"direct"}]});
        let config_path = work.join("peer.json");
        save(&config_path, &config);
        let check = Command::new(&binary)
            .args(["check", "-c"])
            .arg(&config_path)
            .output()
            .unwrap();
        fs::write(work.join("peer-check.stderr"), &check.stderr).unwrap();
        assert!(check.status.success());
        drop(reservations);
        let child = Command::new(&binary)
            .args(["run", "-c"])
            .arg(config_path)
            .stdout(Stdio::from(File::create(work.join("peer.stdout")).unwrap()))
            .stderr(Stdio::from(File::create(work.join("peer.stderr")).unwrap()))
            .spawn()
            .unwrap();
        let mut owner = Self {
            child,
            work: work.to_path_buf(),
        };
        let deadline = Instant::now() + IO;
        for port in ports {
            loop {
                assert!(
                    owner.child.try_wait().unwrap().is_none(),
                    "fixed peer exited during preparation"
                );
                if TcpStream::connect_timeout(
                    &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                    Duration::from_millis(100),
                )
                .is_ok()
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "fixed peer readiness exceeded budget"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        save(
            &work.join("PEER_READY.json"),
            &json!({"pid":owner.child.id(),"ports":ports,"version":"1.14.4","fixed_budget_seconds":180,"runtime_extension":false}),
        );
        (owner, ports)
    }
    fn stop(mut self, work: &Path) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "peer expired before cleanup"
        );
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        save(
            &work.join("PEER_CLEANUP.json"),
            &json!({"owner_waited":true,"process_exited":true,"status":status.code(),"test_peer_forced_termination":true,"DUT_forced_termination":false}),
        );
    }
}
fn config_with_inbound(
    inbound: Value,
    ports: [u16; 3],
    tcp: [SocketAddrV4; 3],
    udp: [SocketAddrV4; 2],
) -> Value {
    let tls = json!({
        "type": "tls",
        "settings": {
            "serverName": "anytls.test",
            "minVersion": "1.3",
            "maxVersion": "1.3",
            "trust": {"caCertFiles": [root().join("reference/certs/ca.crt")]}
        }
    });
    let mut value = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [],
        "outbound": [
            {
                "tag": "anytls",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": ports[0]},
                "settings": {
                    "password": PASSWORD,
                    "sessionPool": {
                        "checkIntervalSecs": 1,
                        "idleTimeoutSecs": 30,
                        "minIdleSessions": 0
                    }
                },
                "security": tls
            },
            {
                "tag": "trojan",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": ports[1]},
                "settings": {"password": PASSWORD},
                "security": tls
            },
            {
                "tag": "vmess",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": ports[2]},
                "settings": {"uuid": UUID, "cipher": "aes-128-gcm"},
                "security": {"type": "none"}
            }
        ],
        "route": {
            "rules": [
                {"when": {"all": [{"network": ["tcp"]}, {"dstPort": [tcp[0].port()]}]}, "action": {"type": "route", "outbound": "anytls"}},
                {"when": {"all": [{"network": ["tcp"]}, {"dstPort": [tcp[1].port()]}]}, "action": {"type": "route", "outbound": "trojan"}},
                {"when": {"all": [{"network": ["tcp"]}, {"dstPort": [tcp[2].port()]}]}, "action": {"type": "route", "outbound": "vmess"}},
                {"when": {"all": [{"network": ["udp"]}, {"dstPort": [udp[0].port()]}]}, "action": {"type": "route", "outbound": "trojan"}},
                {"when": {"all": [{"network": ["udp"]}, {"dstPort": [udp[1].port()]}]}, "action": {"type": "route", "outbound": "vmess"}}
            ],
            "final": "anytls"
        }
    });
    value["inbound"] = Value::Array(vec![inbound]);
    value
}

fn socks_config(ports: [u16; 3], tcp: [SocketAddrV4; 3], udp: [SocketAddrV4; 2]) -> Value {
    config_with_inbound(
        json!({
            "tag": "unused",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10899},
            "settings": {"versions": ["5"], "udpRelay": false}
        }),
        ports,
        tcp,
        udp,
    )
}

fn tun_config(ports: [u16; 3], tcp: [SocketAddrV4; 3], udp: [SocketAddrV4; 2]) -> Value {
    config_with_inbound(
        json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/24"],
                "mtu": MTU,
                "stack": "weneed",
                "route": {"autoRoute": false},
                "dns": {"mode": "disabled"},
                "icmp": {"forwarding": false}
            }
        }),
        ports,
        tcp,
        udp,
    )
}
type TargetRows = Arc<Mutex<Vec<Value>>>;
async fn tcp_target(
    label: &'static str,
    rows: TargetRows,
    stop: CancellationToken,
) -> (SocketAddrV4, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = v4(listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        let mut id = 0u64;
        loop {
            tokio::select! {biased;
                ()=stop.cancelled()=>break,
                accepted=listener.accept()=>{
                    let (mut socket,peer)=accepted.unwrap(); id+=1; let connection=id;
                    let rows=rows.clone();
                    connections.spawn(async move {
                        let mut buffer=[0u8;4096]; let mut messages=Vec::new();
                        loop { match socket.read(&mut buffer).await {
                            Ok(0)|Err(_)=>break,
                            Ok(n)=>{messages.push(json!({"bytes":n,"sha256":sha(&buffer[..n]),"payload_hex":hex(&buffer[..n])})); if socket.write_all(&buffer[..n]).await.is_err(){break;}}
                        }}
                        let _=socket.shutdown().await;
                        rows.lock().unwrap().push(json!({"protocol":label,"transport":"tcp","connection":connection,"target":address.to_string(),"peer":peer.to_string(),"messages":messages,"naturally_released":true}));
                    });
                }
            }
        }
        while let Some(result) = connections.join_next().await {
            result.unwrap();
        }
    });
    (address, task)
}
async fn udp_target(
    label: &'static str,
    rows: TargetRows,
    stop: CancellationToken,
) -> (SocketAddrV4, JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = v4(socket.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            tokio::select! {biased;
                ()=stop.cancelled()=>break,
                packet=socket.recv_from(&mut buffer)=>{let (n,peer)=packet.unwrap();
                    rows.lock().unwrap().push(json!({"protocol":label,"transport":"udp","target":address.to_string(),"peer":peer.to_string(),"bytes":n,"sha256":sha(&buffer[..n])}));
                    socket.send_to(&buffer[..n],peer).await.unwrap();}
            }
        }
    });
    (address, task)
}
struct TcpApp {
    owner: TunTcpHandle,
    stream: DuplexStream,
    source: SocketAddrV4,
    target: SocketAddrV4,
    label: String,
    lease: u64,
}
impl TcpApp {
    async fn exchange(&mut self, tag: &str, events: &mut Vec<Value>) {
        println!(
            "LIFECYCLE_TCP {} phase={tag} lease={}",
            self.label, self.lease
        );
        let data = format!("lifecycle|{}|{tag}|", self.label).into_bytes();
        tokio::time::timeout(IO, async {
            self.stream.write_all(&data).await.unwrap();
            let mut reply = vec![0; data.len()];
            self.stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, data);
        })
        .await
        .unwrap();
        events.push(json!({"kind":"roundtrip","label":self.label,"transport":"tcp","phase":tag,"source":self.source.to_string(),"target":self.target.to_string(),"lease_id":self.lease,"bytes":data.len(),"sha256":sha(&data)}));
    }
    async fn close(mut self, cancelled: bool, events: &mut Vec<Value>) {
        if !cancelled {
            self.stream.shutdown().await.unwrap();
        }
        let mut buffer = Vec::new();
        let result = tokio::time::timeout(IO, self.stream.read_to_end(&mut buffer))
            .await
            .unwrap();
        if !cancelled {
            assert!(result.is_ok(), "normal TCP close: {result:?}");
            assert_eq!(buffer, [] as [u8; 0]);
        }
        drop(self.stream);
        let report = self.owner.stop().await.unwrap();
        events.push(json!({"kind":"application_join","label":self.label,"transport":"tcp","cancelled":cancelled,"lease_id":self.lease,"report":format!("{report:?}")}));
    }
}
struct UdpApp {
    link: MemoryPacketIo,
    source: SocketAddrV4,
    target: SocketAddrV4,
    label: String,
    lease: u64,
}
impl UdpApp {
    async fn exchange(&mut self, tag: &str, events: &mut Vec<Value>) {
        println!(
            "LIFECYCLE_UDP {} phase={tag} lease={}",
            self.label, self.lease
        );
        let payload = format!("lifecycle|{}|{tag}|", self.label).into_bytes();
        let datagram = UdpDatagram {
            source: self.source.into(),
            destination: self.target.into(),
            payload: payload.clone(),
        };
        let packet = encode_udp_packet(&datagram, MTU).unwrap();
        tokio::time::timeout(IO, async {
            loop {
                match self.link.try_send(&packet) {
                    Ok(()) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::task::yield_now().await;
                    }
                    Err(e) => panic!("UDP ingress: {e}"),
                }
            }
            loop {
                if let Some(reply) = self.link.try_recv().unwrap() {
                    let reply = decode_udp_packet(&reply, MTU).unwrap();
                    assert_eq!(reply.source, std::net::SocketAddr::V4(self.target));
                    assert_eq!(reply.destination, std::net::SocketAddr::V4(self.source));
                    assert_eq!(reply.payload, payload);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        events.push(json!({"kind":"roundtrip","label":self.label,"transport":"udp","phase":tag,"source":self.source.to_string(),"target":self.target.to_string(),"lease_id":self.lease,"bytes":payload.len(),"sha256":sha(&payload)}));
    }
}
async fn wait_leases_absent(authority: &NetworkAuthority, ids: &[u64]) {
    tokio::time::timeout(IO, async {
        while ids.iter().any(|id| active(authority).contains(id)) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
}
fn event_json(authority: &NetworkAuthority) -> Value {
    let export = authority.network_causal_events(0, 4096);
    json!({"summary":format!("{:?}",export.summary),"events":export.events.iter().map(|e|json!({"sequence":e.event_sequence,"kind":e.kind.as_str(),"lease_id":e.lease_id,"source_epoch":e.source_epoch,"source_sequence":e.source_sequence,"owner":e.owner.map(crate::NetworkOwnerKind::as_str),"cause":e.cause.map(crate::NetworkCancellationCause::as_str),"related_event":e.related_event,"first_effective":e.first_effective})).collect::<Vec<_>>()})
}

#[test]
#[ignore = "fixed peer local acceptance opt-in"]
fn protocol_preparation_and_coverage_isolation() {
    let work = root().join("evidence/local-default");
    fs::create_dir_all(&work).unwrap();
    let values = socks_config(
        [1, 2, 3],
        [
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1001),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1002),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1003),
        ],
        [
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1004),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1005),
        ],
    );
    let purposes = [
        PlatformNetworkPurpose::AnyTlsTcp,
        PlatformNetworkPurpose::TrojanRawTcp,
        PlatformNetworkPurpose::VmessRawTcp,
        PlatformNetworkPurpose::ShadowsocksRawTcp,
    ];
    for purpose in purposes {
        let coverage = PlatformNetworkCoverage::none().with(purpose);
        for other in purposes {
            assert_eq!(coverage.supports(other), purpose == other);
        }
    }
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&values.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        platform.clone(),
        policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(prepared.status().state(), crate::CoreLifecycleState::Prepared);
    assert_eq!(platform.report(), crate::PlatformNetworkReport::default());
    save(
        &work.join("RESULT.json"),
        &json!({"passed":true,"listeners_prepared":prepared.listener_addrs().len(),"coverage_pairwise_isolated":true,"new_sockets":platform.report().sockets_created(),"scope":"pure normal builder preparation"}),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fixed peer local acceptance opt-in"]
async fn one_core_all_protocols_packet_lifecycle() {
    let run = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let work = root().join(format!("evidence/local-lifecycle-{run}"));
    fs::create_dir_all(&work).unwrap();
    save(
        &root().join("evidence/LOCAL_LATEST.json"),
        &json!({"root":work}),
    );
    tokio::time::timeout(Duration::from_mins(3), run_lifecycle(&work))
        .await
        .unwrap();
}

#[allow(
    clippy::too_many_lines,
    reason = "One acceptance transaction retains all simultaneous flows, cancellation gates and natural cleanup"
)]
async fn run_lifecycle(work: &Path) {
    let (peer, ports) = Peer::start(work);
    let rows = Arc::new(Mutex::new(Vec::new()));
    let targets_stop = CancellationToken::new();
    let mut target_tasks = Vec::new();
    let mut tcp_targets = Vec::new();
    let mut udp_targets = Vec::new();
    for protocol in ["anytls", "trojan", "vmess"] {
        let (address, task) = tcp_target(protocol, rows.clone(), targets_stop.clone()).await;
        tcp_targets.push(address);
        target_tasks.push(task);
    }
    for protocol in ["trojan", "vmess"] {
        let (address, task) = udp_target(protocol, rows.clone(), targets_stop.clone()).await;
        udp_targets.push(address);
        target_tasks.push(task);
    }
    let config = tun_config(
        ports,
        tcp_targets.clone().try_into().unwrap(),
        udp_targets.clone().try_into().unwrap(),
    );
    save(&work.join("client.json"), &config);
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let authority = network.network_authority().clone();
    let (hub, mut links) = PacketHub::new(16);
    let prepared = PreparedTunCore::prepare(
        &parse_native_config_json(&config.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        network,
        policy(),
        None,
    )
    .unwrap();
    let udp_limits = crate::tun_udp::TunUdpConfig {
        idle_timeout: Duration::from_secs(8),
        ..crate::tun_udp::TunUdpConfig::default()
    };
    let core = prepared
        .start_with_udp(hub, TunTcpConfig::default(), udp_limits)
        .await
        .unwrap();
    let mut events = Vec::new();
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for (index, protocol) in ["anytls", "trojan", "vmess"].iter().enumerate() {
        for role in ["initial", "survivor"] {
            let before = active(&authority);
            let (source, link) = links.remove(0);
            let (owner, stream, _) =
                spawn_client(link, TunTcpConfig::default(), source, tcp_targets[index]).unwrap();
            let mut app = TcpApp {
                owner,
                stream,
                source,
                target: tcp_targets[index],
                label: format!("{protocol}-{role}"),
                lease: 0,
            };
            app.exchange("admit-before-cancel", &mut events).await;
            app.lease = new_lease(&authority, &before);
            events.last_mut().unwrap()["lease_id"] = json!(app.lease);
            tcp.push(Some(app));
        }
    }
    for (index, protocol) in ["trojan", "vmess"].iter().enumerate() {
        for role in ["initial", "survivor"] {
            let before = active(&authority);
            let (source, link) = links.remove(0);
            let mut app = UdpApp {
                link,
                source,
                target: udp_targets[index],
                label: format!("{protocol}-udp-{role}"),
                lease: 0,
            };
            app.exchange("admit-before-cancel", &mut events).await;
            app.lease = new_lease(&authority, &before);
            events.last_mut().unwrap()["lease_id"] = json!(app.lease);
            udp.push(Some(app));
        }
    }
    assert_eq!(
        active(&authority).len(),
        10,
        "all active logical flows require independent physical leases"
    );
    // Each directed cancel runs while same-protocol and mixed TCP/UDP business stays active.
    for index in [0usize, 2, 4] {
        let app = tcp[index].take().unwrap();
        let id = app.lease;
        events.push(json!({"kind":"directed_cancel","transport":"tcp","label":app.label,"lease_id":id,"mechanism":"existing physical lease cancellation_token.cancel","source_qualification_claimed":false}));
        token(&authority, id).cancel();
        app.close(true, &mut events).await;
        wait_leases_absent(&authority, &[id]).await;
        for survivor in tcp.iter_mut().flatten() {
            survivor
                .exchange(&format!("after-tcp-cancel-{index}"), &mut events)
                .await;
        }
        for survivor in udp.iter_mut().flatten() {
            survivor
                .exchange(&format!("after-tcp-cancel-{index}"), &mut events)
                .await;
        }
    }
    for index in [0usize, 2] {
        let app = udp[index].take().unwrap();
        let id = app.lease;
        events.push(json!({"kind":"directed_cancel","transport":"udp","label":app.label,"lease_id":id,"mechanism":"existing physical lease cancellation_token.cancel","source_qualification_claimed":false}));
        token(&authority, id).cancel();
        wait_leases_absent(&authority, &[id]).await;
        for survivor in tcp.iter_mut().flatten() {
            survivor
                .exchange(&format!("after-udp-cancel-{index}"), &mut events)
                .await;
        }
        for survivor in udp.iter_mut().flatten() {
            survivor
                .exchange(&format!("after-udp-cancel-{index}"), &mut events)
                .await;
        }
    }
    // Natural TCP finish and UDP idle expiry, before constructing fresh active stop targets.
    for app in tcp.iter_mut().filter_map(Option::take) {
        app.close(false, &mut events).await;
    }
    let udp_ids = udp.iter().flatten().map(|a| a.lease).collect::<Vec<_>>();
    wait_leases_absent(&authority, &udp_ids).await;
    events
        .push(json!({"kind":"udp_natural_idle_release","leases":udp_ids,"idle_timeout_seconds":8}));
    drop(udp);
    let mut stop_apps = Vec::new();
    for (index, protocol) in ["anytls", "trojan", "vmess"].iter().enumerate() {
        let (source, link) = links.remove(0);
        let (owner, stream, _) =
            spawn_client(link, TunTcpConfig::default(), source, tcp_targets[index]).unwrap();
        let mut app = TcpApp {
            owner,
            stream,
            source,
            target: tcp_targets[index],
            label: format!("{protocol}-scope-stop"),
            lease: 0,
        };
        app.exchange("fresh-active-before-Core-stop", &mut events)
            .await;
        stop_apps.push(app);
    }
    let mut stop_udp = Vec::new();
    for (index, protocol) in ["trojan", "vmess"].iter().enumerate() {
        let (source, link) = links.remove(0);
        let mut app = UdpApp {
            link,
            source,
            target: udp_targets[index],
            label: format!("{protocol}-udp-scope-stop"),
            lease: 0,
        };
        app.exchange("fresh-active-before-Core-stop", &mut events)
            .await;
        stop_udp.push(app);
    }
    let before_stop = format!("{:?}", core.snapshot());
    core.request_stop();
    let report = core.stop().await.unwrap();
    for app in stop_apps {
        app.close(true, &mut events).await;
    }
    drop(stop_udp);
    targets_stop.cancel();
    for task in target_tasks {
        tokio::time::timeout(IO, task).await.unwrap().unwrap();
    }
    // Resolve fresh logical applications by their actual tuple. AnyTLS may
    // reuse an idle physical lease, so new admission is not "new lease ID".
    for event in events
        .iter_mut()
        .filter(|event| event["kind"] == "roundtrip")
    {
        let source = event["source"].as_str().unwrap();
        let target = event["target"].as_str().unwrap();
        if event["transport"] == "tcp" {
            let record = report
                .records
                .iter()
                .find(|record| {
                    record.source.to_string() == source && record.destination.to_string() == target
                })
                .unwrap();
            if event["lease_id"] != 0 {
                assert_eq!(event["lease_id"], json!(record.network_lease_id));
            }
            event["lease_id"] = json!(record.network_lease_id);
            event["protocol_session_id"] = json!(record.protocol_session_id);
        } else {
            let record = report
                .udp
                .records
                .iter()
                .find(|record| {
                    record.source.to_string() == source && record.destination.to_string() == target
                })
                .unwrap();
            if event["lease_id"] != 0 {
                assert_eq!(event["lease_id"], json!(record.network_lease_id));
            }
            event["lease_id"] = json!(record.network_lease_id);
        }
    }
    save(&work.join("APPLICATION_EVENTS.json"), &json!(events));
    save(
        &work.join("TARGET_EVENTS.json"),
        &json!(*rows.lock().unwrap()),
    );
    save(&work.join("CAUSAL_EVENTS.json"), &event_json(&authority));
    fs::write(work.join("CORE_REPORT.txt"), format!("{report:#?}\n")).unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.network_active_leases, 0);
    assert_eq!(report.raw_io, 0);
    assert_eq!(report.registry_entries, 0);
    assert!(!report.drain_timed_out);
    assert!(!report.shutdown_bound_exceeded);
    assert_eq!(report.snapshot.tasks_started, report.snapshot.tasks_joined);
    assert_eq!(
        report.udp.snapshot.tasks_started,
        report.udp.snapshot.tasks_joined
    );
    let tcp_records=report.records.iter().map(|r|json!({"id":r.id,"source":r.source.to_string(),"target":r.destination.to_string(),"outbound_index":r.outbound_index,"lease_id":r.network_lease_id,"protocol_session_id":r.protocol_session_id,"outcome":format!("{:?}",r.outcome)})).collect::<Vec<_>>();
    let udp_records=report.udp.records.iter().map(|r|json!({"id":r.id,"source":r.source.to_string(),"target":r.destination.to_string(),"outbound_index":r.outbound_index,"lease_id":r.network_lease_id,"end":format!("{:?}",r.end),"sent":r.sent_datagrams,"received":r.received_datagrams})).collect::<Vec<_>>();
    save(
        &work.join("RESULT.json"),
        &json!({"passed":true,"one_Core":true,"one_packet_owner":true,"entry":"existing IPv4 packet TUN frontend over MemoryPacketIo; TCP smoltcp app, UDP real encoded IP packets","SOCKS_UDP_added":false,"AnyTLS_UDP_added":false,"source_qualification_claimed":false,"TCP_protocols":["anytls","trojan","vmess"],"UDP_protocols":["trojan","vmess"],"initial_concurrent_leases":10,"directed_TCP_cancels":3,"directed_UDP_cancels":2,"before_stop":before_stop,"cleanup_clean":report.cleanup_clean,"native_resources":format!("{:?}",report.native_resources),"tcp_records":tcp_records,"udp_records":udp_records,"DUT_forced_termination":false,"natural_Core_join":true}),
    );
    peer.stop(work);
    println!(
        "LIFECYCLE_LOCAL_RESULT {}",
        work.join("RESULT.json").display()
    );
}
