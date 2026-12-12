// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed-peer mixed IPv4 acceptance on the existing packet stack.
use super::*;
use crate::tun_core::{AnyTlsPoolSnapshot, TunCore, TunFlowOutcome};
use crate::{AsyncRawSocksSessionTermination, GrpcCorePolicy, VlessRawUploadEnd};

const PROTOCOLS: [&str; 10] = [
    "anytls-tcp",
    "trojan-tcp",
    "vmess-tcp",
    "trojan-udp",
    "vmess-udp",
    "direct-tcp",
    "vless-tcp",
    "ws-tcp",
    "wss-tcp",
    "grpc-tcp",
];
const OUTBOUND_INDICES: [usize; 10] = [0, 1, 2, 1, 2, 3, 4, 5, 6, 7];
const WS_PATH: &str = "/stage19-fixed-ws";
const GRPC_SERVICE: &str = "stage19-fixed-grpc";
const CADENCE: Duration = Duration::from_millis(900);
const POST_GATE_ROUNDS: usize = 11;
const UDP_IDLE: Duration = Duration::from_secs(8);

fn owned_asset(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).expect("fixed asset supplied by local supervisor"))
}

fn record_asset(path: &Path, expected: &str) -> Value {
    let bytes = fs::read(path).unwrap();
    let actual = sha(&bytes);
    assert_eq!(actual, expected, "fixed input identity: {}", path.display());
    json!({"path":path,"size":bytes.len(),"sha256":actual})
}

fn fixed_tls() -> Value {
    json!({"serverName":"anytls.test",
        "rootCertificates":[owned_asset("WENEED_STAGE19_CA")],
        "minVersion":"1.3","maxVersion":"1.3"})
}

fn proxy_settings() -> [Value; 4] {
    let mut wss_tls = fixed_tls();
    wss_tls["alpn"] = json!(["http/1.1"]);
    let mut grpc_tls = fixed_tls();
    grpc_tls["alpn"] = json!(["h2"]);
    [
        json!({"network":"raw","security":"none"}),
        json!({"network":"ws","security":"none","wsSettings":{"path":WS_PATH}}),
        json!({"network":"ws","security":"tls","wsSettings":{"path":WS_PATH},
            "tlsSettings":wss_tls}),
        json!({"network":"grpc","security":"tls","tlsSettings":grpc_tls,
            "grpcSettings":{"serviceName":GRPC_SERVICE,"multiMode":false}}),
    ]
}

fn start_one_peer(
    work: &Path,
    name: &str,
    binary: &Path,
    config: &Value,
    reservations: Vec<TcpListener>,
    xray: bool,
) -> Peer {
    let version = Command::new(binary).arg("version").output().unwrap();
    fs::write(work.join(format!("{name}.version.stdout")), &version.stdout).unwrap();
    fs::write(work.join(format!("{name}.version.stderr")), &version.stderr).unwrap();
    assert!(version.status.success());
    let ports: Vec<_> = reservations
        .iter()
        .map(|r| r.local_addr().unwrap().port())
        .collect();
    let config_path = work.join(format!("{name}.json"));
    save(&config_path, config);
    let check_args = if xray {
        ["run", "-test", "-config"].as_slice()
    } else {
        ["check", "-c"].as_slice()
    };
    let check = Command::new(binary)
        .args(check_args)
        .arg(&config_path)
        .output()
        .unwrap();
    fs::write(work.join(format!("{name}.check.stdout")), &check.stdout).unwrap();
    fs::write(work.join(format!("{name}.check.stderr")), &check.stderr).unwrap();
    assert!(check.status.success(), "{name} peer configuration check");
    drop(reservations);
    let child = Command::new(binary)
        .args(["run", if xray { "-config" } else { "-c" }])
        .arg(config_path)
        .stdout(Stdio::from(
            File::create(work.join(format!("{name}.stdout"))).unwrap(),
        ))
        .stderr(Stdio::from(
            File::create(work.join(format!("{name}.stderr"))).unwrap(),
        ))
        .spawn()
        .unwrap();
    let mut peer = Peer {
        child,
        work: work.join(name),
    };
    let deadline = Instant::now() + IO;
    for &port in &ports {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        loop {
            assert!(
                peer.child.try_wait().unwrap().is_none(),
                "{name} peer startup"
            );
            if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "{name} peer readiness");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    save(
        &work.join(format!("{name}.ready.json")),
        &json!({
            "pid":peer.child.id(),"ports":ports,"transport":"loopback IPv4",
            "supervised_budget_seconds":180
        }),
    );
    peer
}

fn start_peers(work: &Path, targets: &[SocketAddrV4]) -> (Peer, Peer, [u16; 3], [u16; 4]) {
    let singbox = owned_asset("WENEED_STAGE19_SINGBOX");
    let xray = owned_asset("WENEED_STAGE19_XRAY");
    let certificate = owned_asset("WENEED_STAGE19_CERT");
    let key = owned_asset("WENEED_STAGE19_KEY");
    for name in ["singbox", "xray"] {
        fs::create_dir(work.join(name)).unwrap();
    }
    save(
        &work.join("PEER_INPUTS.json"),
        &json!([
            record_asset(
                &singbox,
                "8f30682ee198855440d2a7fe070d5d3653793b2d01bb8c85eea88f93bbe7c8b9"
            ),
            record_asset(
                &singbox.with_file_name("libcronet.dll"),
                "3217c6260fbca5f16072e0b79735742f40109a63bb0ff88fd6b96dd6b54a2928"
            ),
            record_asset(
                &xray,
                "9915466a4c2f6465f797a75a3654236db7e0fff12ae8897a1a5c76d192bf4ae4"
            ),
        ]),
    );
    let sing_reservations = [reserve(), reserve(), reserve()];
    let sing_ports = sing_reservations
        .each_ref()
        .map(|r| r.local_addr().unwrap().port());
    let xray_reservations = [reserve(), reserve(), reserve(), reserve()];
    let xray_ports = xray_reservations
        .each_ref()
        .map(|r| r.local_addr().unwrap().port());
    let tls = json!({"enabled":true,"certificate_path":certificate,"key_path":key,
        "min_version":"1.3","max_version":"1.3"});
    let sing_config = json!({"log":{"level":"debug","timestamp":true},"inbounds":[
        {"type":"anytls","tag":"anytls","listen":"127.0.0.1","listen_port":sing_ports[0],
            "users":[{"name":"test","password":PASSWORD}],"tls":tls},
        {"type":"trojan","tag":"trojan","listen":"127.0.0.1","listen_port":sing_ports[1],
            "users":[{"name":"test","password":PASSWORD}],"tls":tls},
        {"type":"vmess","tag":"vmess","listen":"127.0.0.1","listen_port":sing_ports[2],
            "users":[{"name":"test","uuid":UUID,"alterId":0}]}],
        "outbounds":[{"type":"direct","tag":"direct"}]});
    let xray_inbounds: Vec<_> = proxy_settings()
        .into_iter()
        .zip(xray_ports)
        .zip(["vless", "ws", "wss", "grpc"])
        .map(|((mut stream, port), tag)| {
            if stream["security"] == "tls" {
                stream["tlsSettings"]
                    .as_object_mut()
                    .unwrap()
                    .remove("rootCertificates");
                stream["tlsSettings"]["certificates"] =
                    json!([{"certificateFile":certificate,"keyFile":key}]);
            }
            json!({"tag":tag,"listen":"127.0.0.1","port":port,"protocol":"vless",
                "settings":{"decryption":"none","clients":[{"id":UUID,"email":tag}]},
                "streamSettings":stream})
        })
        .collect();
    let target_ports = targets[6..]
        .iter()
        .map(|target| target.port().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let xray_config = json!({"log":{"loglevel":"debug","access":work.join("xray.access.log")},
    "inbounds":xray_inbounds,"outbounds":[{"protocol":"freedom","tag":"direct",
        "settings":{"finalRules":[
            {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":target_ports},
            {"action":"block","network":"tcp,udp","blockDelay":"0"}
        ]}}]});
    let sing = start_one_peer(
        work,
        "singbox",
        &singbox,
        &sing_config,
        sing_reservations.into(),
        false,
    );
    let xray = start_one_peer(
        work,
        "xray",
        &xray,
        &xray_config,
        xray_reservations.into(),
        true,
    );
    (sing, xray, sing_ports, xray_ports)
}

fn native_fixed_tls(alpn: Option<&[&str]>) -> Value {
    let mut settings = json!({
        "serverName": "anytls.test",
        "minVersion": "1.3",
        "maxVersion": "1.3",
        "trust": {"caCertFiles": [owned_asset("WENEED_STAGE19_CA")]}
    });
    if let Some(alpn) = alpn {
        settings["alpn"] = json!(alpn);
    }
    json!({"type": "tls", "settings": settings})
}

fn mixed_config(sing_ports: [u16; 3], xray_ports: [u16; 4], targets: &[SocketAddrV4]) -> Value {
    let tls = native_fixed_tls(None);
    let mut outbounds = vec![
        json!({
            "tag": "anytls",
            "protocol": "anytls",
            "server": {"address": "127.0.0.1", "port": sing_ports[0]},
            "settings": {
                "password": PASSWORD,
                "sessionPool": {
                    "checkIntervalSecs": 1,
                    "idleTimeoutSecs": 45,
                    "minIdleSessions": 0
                }
            },
            "security": tls
        }),
        json!({
            "tag": "trojan",
            "protocol": "trojan",
            "server": {"address": "127.0.0.1", "port": sing_ports[1]},
            "settings": {"password": PASSWORD},
            "security": tls
        }),
        json!({
            "tag": "vmess",
            "protocol": "vmess",
            "server": {"address": "127.0.0.1", "port": sing_ports[2]},
            "settings": {"uuid": UUID, "cipher": "aes-128-gcm"},
            "security": {"type": "none"}
        }),
        json!({"tag": "direct", "protocol": "direct"}),
    ];
    let vless_specs: [(&str, Value, Value); 4] = [
        ("vless", json!({"type": "tcp"}), json!({"type": "none"})),
        (
            "ws",
            json!({"type": "ws", "settings": {"path": WS_PATH}}),
            json!({"type": "none"}),
        ),
        (
            "wss",
            json!({"type": "ws", "settings": {"path": WS_PATH}}),
            native_fixed_tls(Some(&["http/1.1"])),
        ),
        (
            "grpc",
            json!({"type": "grpc", "settings": {"serviceName": GRPC_SERVICE, "multiMode": false}}),
            native_fixed_tls(Some(&["h2"])),
        ),
    ];
    for ((tag, transport, security), port) in vless_specs.into_iter().zip(xray_ports) {
        outbounds.push(json!({
            "tag": tag,
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": port},
            "settings": {"uuid": UUID},
            "transport": transport,
            "security": security
        }));
    }
    let mut rules: Vec<_> = targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            let tag = &outbounds[OUTBOUND_INDICES[index]]["tag"];
            let transport = if index == 3 || index == 4 { "udp" } else { "tcp" };
            json!({
                "when": {"all": [{"network": [transport]}, {"dstPort": [target.port()]}]},
                "action": {"type": "route", "outbound": tag}
            })
        })
        .collect();
    rules.push(json!({"action": {"type": "reject"}}));
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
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
        }],
        "outbound": outbounds,
        "route": {"rules": rules}
    })
}

struct Flow {
    protocol: usize,
    role: &'static str,
    admission_cycle: usize,
    label: String,
    source: SocketAddrV4,
    target: SocketAddrV4,
    lease: u64,
    app: App,
}

enum App {
    Tcp {
        owner: TunTcpHandle,
        stream: DuplexStream,
    },
    Udp(MemoryPacketIo),
}

fn elapsed_ns(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_nanos()).unwrap()
}

fn scope_evidence(scope: ResolverScope) -> Value {
    json!({"authority_id":scope.authority_id(),"selection_version":scope.selection_version(),
        "path_version":scope.path_version(),"resolver_version":scope.resolver_version()})
}

fn anytls_counters(pools: &[AnyTlsPoolSnapshot]) -> Vec<Value> {
    pools.iter().map(|pool| {
        let sessions: Vec<_> = pool.sessions.iter().map(|session| {
            json!({"session_id":session.session_id,"lease_id":session.lease_id,
                "scope":session.scope.map(scope_evidence),"stream_id":session.stream_id,
                "active_streams":session.active_streams,"closing":session.closing,
                "accepting_new":session.accepting_new})
        }).collect();
        json!({"outbound_index":pool.outbound_index,"physical_started":pool.physical_started,
            "physical_io_joined":pool.physical_io_joined,"task_panics":pool.task_panics,
            "task_cancellations":pool.task_cancellations,"idle_worker_running":pool.idle_worker_running,
            "sessions":sessions})
    }).collect()
}

impl Flow {
    fn new(
        protocol: usize,
        role: &'static str,
        admission_cycle: usize,
        run: &str,
        source: SocketAddrV4,
        link: MemoryPacketIo,
        target: SocketAddrV4,
    ) -> Self {
        let app = if protocol == 3 || protocol == 4 {
            App::Udp(link)
        } else {
            let (owner, stream, _) =
                spawn_client(link, TunTcpConfig::default(), source, target).unwrap();
            App::Tcp { owner, stream }
        };
        let label = format!("{run}|{role}|{admission_cycle}|{}", PROTOCOLS[protocol]);
        Self {
            protocol,
            role,
            admission_cycle,
            label,
            source,
            target,
            lease: 0,
            app,
        }
    }

    async fn exchange(&mut self, phase: &str, cycle: usize, log: &mut Transcript) {
        let sent = elapsed_ns(log.origin);
        let payload = format!("stage19|{}|{cycle}|{phase}|{sent}\n", self.label).into_bytes();
        let reply = tokio::time::timeout(IO, async {
            match &mut self.app {
                App::Tcp { stream, .. } => {
                    stream.write_all(&payload).await.unwrap();
                    let mut reply = vec![0; payload.len()];
                    stream.read_exact(&mut reply).await.unwrap();
                    reply
                }
                App::Udp(link) => {
                    let packet = encode_udp_packet(
                        &UdpDatagram {
                            source: self.source.into(),
                            destination: self.target.into(),
                            payload: payload.clone(),
                        },
                        MTU,
                    )
                    .unwrap();
                    link.try_send(&packet).unwrap();
                    loop {
                        if let Some(packet) = link.try_recv().unwrap() {
                            let reply = decode_udp_packet(&packet, MTU).unwrap();
                            assert_eq!(
                                reply.source,
                                std::net::SocketAddr::V4(self.target),
                                "UDP response source"
                            );
                            assert_eq!(
                                reply.destination,
                                std::net::SocketAddr::V4(self.source),
                                "UDP response destination"
                            );
                            break reply.payload;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|error| panic!("{} {phase} I/O deadline: {error:?}", self.label));
        assert_eq!(reply, payload, "same application bytes: {}", self.label);
        log.push(json!({"kind":"roundtrip","role":self.role,"cycle":cycle,
            "admission_cycle":self.admission_cycle,"phase":phase,"label":self.label,
            "protocol":PROTOCOLS[self.protocol],"source":self.source.to_string(),
            "target":self.target.to_string(),"lease_id":self.lease,"sent_ns":sent,
            "received_ns":elapsed_ns(log.origin),"bytes":payload.len(),"payload_hex":hex(&payload),
            "request_sha256":sha(&payload),"response_sha256":sha(&reply)}));
    }

    async fn finish(self, cancelled: bool, log: &mut Transcript) {
        if let App::Tcp { owner, mut stream } = self.app {
            if !cancelled {
                stream.shutdown().await.unwrap();
            }
            let mut tail = Vec::new();
            let end = tokio::time::timeout(IO, stream.read_to_end(&mut tail))
                .await
                .unwrap();
            drop(stream);
            let owner_report = owner.stop().await.unwrap();
            log.push(
                json!({"kind":"application_join","label":self.label,"lease_id":self.lease,
                "cancelled":cancelled,"observed_ns":elapsed_ns(log.origin),
                "app_end":format!("{end:?}"),"unexpected_tail_hex":hex(&tail),
                "report":format!("{owner_report:?}")}),
            );
            assert!(
                cancelled || end.is_ok(),
                "normal app finish: {} {end:?}",
                self.label
            );
            assert!(
                tail.is_empty(),
                "unaccounted business bytes: {}",
                self.label
            );
        }
    }
}

struct Transcript {
    origin: Instant,
    raw: File,
    rows: Vec<Value>,
}

impl Transcript {
    fn push(&mut self, row: Value) {
        use std::io::Write as _;
        serde_json::to_writer(&mut self.raw, &row).unwrap();
        self.raw.write_all(b"\n").unwrap();
        self.raw.flush().unwrap();
        self.rows.push(row);
    }
}

struct Work<'a> {
    root: &'a Path,
    run: String,
    authority: &'a NetworkAuthority,
    links: std::vec::IntoIter<(SocketAddrV4, MemoryPacketIo)>,
    targets: Vec<SocketAddrV4>,
    log: Transcript,
}

impl Work<'_> {
    async fn admit(
        &mut self,
        protocol: usize,
        role: &'static str,
        cycle: usize,
        reused: Option<u64>,
    ) -> Flow {
        let before = active(self.authority);
        let (source, link) = self.links.next().unwrap();
        let mut flow = Flow::new(
            protocol,
            role,
            cycle,
            &self.run,
            source,
            link,
            self.targets[protocol],
        );
        flow.exchange("admission", cycle, &mut self.log).await;
        flow.lease = match reused {
            Some(expected) => {
                assert!(before.contains(&expected));
                assert_eq!(
                    before,
                    active(self.authority),
                    "reuse must retain the physical set"
                );
                expected
            }
            None => new_lease(self.authority, &before),
        };
        self.log.push(
            json!({"kind":"admitted","protocol":PROTOCOLS[protocol],"label":flow.label,
            "role":role,"cycle":cycle,"lease_id":flow.lease,"physically_reused":reused.is_some(),
            "source":source.to_string(),"target":flow.target.to_string(),
            "observed_ns":elapsed_ns(self.log.origin)}),
        );
        flow
    }

    async fn b_round(&mut self, b: &mut [Flow], cycle: usize, phase: &str) {
        for flow in b {
            assert!(
                active(self.authority).contains(&flow.lease),
                "original B physical lease missing"
            );
            flow.exchange(phase, cycle, &mut self.log).await;
        }
    }

    fn sample(&mut self, core: &TunCore, cycle: usize, phase: &str) {
        let tcp = core.snapshot();
        let udp = core.udp_snapshot();
        let stack = core.stack_snapshot();
        let grpc = core.grpc_snapshot().unwrap();
        let native = core.native_resources_snapshot();
        let scope = self.authority.snapshot();
        self.log.push(json!({
            "kind":"sample","cycle":cycle,"phase":phase,"observed_ns":elapsed_ns(self.log.origin),
            "network":{"active_lease_ids":active(self.authority),"active_leases":scope.active_leases,
                "source_epoch":scope.source_epoch,"accepted_sequence":scope.accepted_sequence,
                "selection_version":scope.selection_version,"path_version":scope.path_version,
                "resolver_version":scope.resolver_version},
            "tcp":{"active":tcp.active,"started":tcp.tasks_started,"finished":tcp.tasks_finished,
                "joined":tcp.tasks_joined,"panics":tcp.task_panics,"dropped_records":tcp.records_dropped},
            "udp":{"active":udp.active_sessions,"sockets":udp.active_sockets,"started":udp.tasks_started,
                "finished":udp.tasks_finished,"joined":udp.tasks_joined,"panics":udp.task_panics,
                "queued_datagrams":udp.queued_datagrams,"queued_bytes":udp.queued_bytes,
                "dropped_records":udp.records_dropped},
            "stack":{"active":stack.active_flows,"queued_packets":stack.queued_packets,
                "udp_queued_ingress":stack.udp_queued_ingress,"udp_queued_output":stack.udp_queued_output,
                "actor_alive":stack.actor_alive},
            "raw_io":core.raw_io_count(),"registry_entries":core.live_registry_entries(),
            "anytls_pool":anytls_counters(&core.anytls_pool_snapshot()),
            "native":{"pending_reads":native.pending_reads,"pending_writes":native.pending_writes,
                "pending_shutdowns":native.pending_shutdowns,"request_buffer_bytes":native.request_buffer_bytes,
                "response_buffer_bytes":native.response_buffer_bytes},
            "grpc":{"physical_connections":grpc.physical_connections,"streams":grpc.active_streams,
                "parents_created":grpc.h2_connections_created,"streams_opened":grpc.streams_opened,
                "pending_admission":grpc.pending_admission,
                "pending_stream_reservations":grpc.pending_stream_reservations,
                "buffered_bytes":grpc.buffered_wire_and_data_bytes,
                "parent_tasks_started":grpc.parent_tasks_started,"parent_tasks_joined":grpc.parent_tasks_joined},
            "configured_dns":core.configured_dns_owner_snapshot().map(|state|format!("{state:?}"))
        }));
    }

    async fn run_cycle(
        &mut self,
        core: &TunCore,
        b: &mut [Flow],
        cycle: usize,
        reused: Option<u64>,
    ) -> u64 {
        let mut a = Vec::new();
        for protocol in 0..5 {
            let existing = if protocol == 0 { reused } else { None };
            a.push(self.admit(protocol, "a", cycle, existing).await);
        }
        self.b_round(b, cycle, "before-action").await;
        self.sample(core, cycle, "before-action");
        let a_ids: Vec<_> = a.iter().map(|flow| flow.lease).collect();
        for flow in &a {
            self.log.push(
                json!({"kind":"local-token-cancel","cycle":cycle,"label":flow.label,
                "lease_id":flow.lease,"observed_ns":elapsed_ns(self.log.origin)}),
            );
            token(self.authority, flow.lease).cancel();
        }
        for flow in a {
            flow.finish(true, &mut self.log).await;
        }
        wait_leases_absent(self.authority, &a_ids).await;
        self.b_round(b, cycle, "after-a-release").await;
        self.sample(core, cycle, "after-a-release");
        let mut udp_a2 = Vec::new();
        let mut anytls_idle_lease = None;
        for protocol in 0..5 {
            let a2 = self.admit(protocol, "a2", cycle, None).await;
            assert!(!a_ids.contains(&a2.lease), "A2 inherited a cancelled lease");
            if a2.protocol == 0 {
                anytls_idle_lease = Some(a2.lease);
            }
            if matches!(a2.app, App::Udp(_)) {
                udp_a2.push(a2);
            } else {
                a2.finish(false, &mut self.log).await;
            }
        }
        let gate_ns = elapsed_ns(self.log.origin);
        self.log.push(
            json!({"kind":"cycle-gate","cycle":cycle,"observed_ns":gate_ns,
            "original_a_released":a_ids}),
        );
        self.sample(core, cycle, "after-a2");
        for round in 0..POST_GATE_ROUNDS {
            let start = tokio::time::Instant::now();
            self.b_round(b, cycle, &format!("gate-{round}")).await;
            self.sample(core, cycle, &format!("gate-{round}"));
            if round + 1 < POST_GATE_ROUNDS {
                tokio::time::sleep_until(start + CADENCE).await;
            }
        }
        let expired: Vec<_> = udp_a2.iter().map(|flow| flow.lease).collect();
        assert!(
            expired
                .iter()
                .all(|id| !active(self.authority).contains(id)),
            "A2 UDP idle release"
        );
        let id = anytls_idle_lease.unwrap();
        assert!(
            active(self.authority).contains(&id),
            "AnyTLS A2 session retained for reuse"
        );
        self.sample(core, cycle, "observation-complete");
        let cycle_file = self.root.join(format!("CYCLE_{cycle}_BOUNDARY.json"));
        save(
            &cycle_file,
            &json!({"gate_ns":gate_ns,"end_ns":elapsed_ns(self.log.origin),
            "a2_udp_released":expired,"anytls_idle_candidate":id}),
        );
        id
    }
}

fn causal_evidence(authority: &NetworkAuthority) -> Value {
    let export = authority.network_causal_events(0, 4096);
    let summary = &export.summary;
    let events: Vec<_> = export
        .events
        .iter()
        .map(|event| {
            let scope = event.scope.map(scope_evidence);
            json!({"sequence":event.event_sequence,"observed_ns":event.monotonic_nanos,
            "recorded_ns":event.recorded_monotonic_nanos,"authority_id":event.authority_id,
            "kind":event.kind.as_str(),"lease_id":event.lease_id,"scope":scope,
            "source_epoch":event.source_epoch,"source_sequence":event.source_sequence,
            "owner":event.owner.map(crate::NetworkOwnerKind::as_str),
            "cause":event.cause.map(crate::NetworkCancellationCause::as_str),
            "related_event":event.related_event,"first_effective":event.first_effective})
        })
        .collect();
    json!({"summary":{"authority_id":summary.authority_id,"process_id":summary.process_id,
        "capacity":summary.capacity,"latest_sequence":summary.latest_sequence,
        "retained_first_sequence":summary.retained_first_sequence,"dropped_events":summary.dropped_events},
        "gap":export.gap,"truncated":export.truncated,"complete":export.complete,"events":events})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Stage19 explicitly supervised loopback packet-dispatch acceptance"]
async fn mixed_transport_packet_gate() {
    let root = owned_asset("WENEED_STAGE19_LOCAL_RUN");
    let run = std::env::var("WENEED_STAGE19_LOCAL_TOKEN").unwrap();
    tokio::time::timeout(Duration::from_mins(3), run_gate(&root, run))
        .await
        .unwrap();
}

#[allow(
    clippy::too_many_lines,
    reason = "One transaction keeps application, packet owner and peer identities through terminal evidence"
)]
async fn run_gate(root: &Path, run: String) {
    let rows = Arc::new(Mutex::new(Vec::new()));
    let stop_targets = CancellationToken::new();
    let mut targets = Vec::new();
    let mut target_owners = Vec::new();
    for (index, protocol) in PROTOCOLS.iter().enumerate() {
        let (address, task) = if index == 3 || index == 4 {
            udp_target(protocol, rows.clone(), stop_targets.clone()).await
        } else {
            tcp_target(protocol, rows.clone(), stop_targets.clone()).await
        };
        targets.push(address);
        target_owners.push(task);
    }
    let (singbox, xray, sing_ports, xray_ports) = start_peers(root, &targets);
    let config = mixed_config(sing_ports, xray_ports, &targets);
    save(&root.join("client.json"), &config);
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let authority = network.network_authority().clone();
    let (hub, links) = PacketHub::new(40);
    let config = parse_native_config_json(&config.to_string()).unwrap();
    let limits = policy().with_grpc(GrpcCorePolicy {
        max_connections: 1,
        max_streams_per_connection: 8,
        ..GrpcCorePolicy::strict()
    });
    let core = PreparedTunCore::prepare(&config, NoDns, FirstAddress, network, limits, None)
        .unwrap()
        .start_with_udp(
            hub,
            TunTcpConfig::default(),
            crate::tun_udp::TunUdpConfig {
                idle_timeout: UDP_IDLE,
                ..crate::tun_udp::TunUdpConfig::default()
            },
        )
        .await
        .unwrap();
    save(
        &root.join("CORE_IDENTITY.json"),
        &json!({"run_token":run,
        "process_id":std::process::id(),"one_packet_owner":true,
        "entry":"PreparedTunCore/MemoryPacketIo IPv4","windows_source_qualified":false}),
    );
    let mut work = Work {
        root,
        run,
        authority: &authority,
        links: links.into_iter(),
        targets,
        log: Transcript {
            origin: Instant::now(),
            raw: File::create(root.join("APPLICATION_EVENTS.jsonl")).unwrap(),
            rows: Vec::new(),
        },
    };
    let mut b = Vec::new();
    for protocol in 0..PROTOCOLS.len() {
        b.push(work.admit(protocol, "b", 0, None).await);
    }
    work.sample(&core, 0, "b-all-live");
    let mut reused = None;
    for cycle in 1..=3 {
        reused = Some(work.run_cycle(&core, &mut b, cycle, reused).await);
    }
    let b_udp_ids: Vec<_> = b
        .iter()
        .filter(|flow| matches!(flow.app, App::Udp(_)))
        .map(|flow| flow.lease)
        .collect();
    for flow in b {
        flow.finish(false, &mut work.log).await;
    }
    wait_leases_absent(&authority, &b_udp_ids).await;
    work.sample(&core, 3, "before-core-stop");
    let report = core.stop().await.unwrap();
    stop_targets.cancel();
    for owner in target_owners {
        tokio::time::timeout(IO, owner).await.unwrap().unwrap();
    }
    let causal = causal_evidence(&authority);
    save(&root.join("APPLICATION_EVENTS.json"), &json!(work.log.rows));
    save(
        &root.join("TARGET_EVENTS.json"),
        &json!(*rows.lock().unwrap()),
    );
    save(&root.join("CAUSAL_EVENTS.json"), &causal);
    fs::write(root.join("CORE_REPORT.txt"), format!("{report:#?}\n")).unwrap();
    let tcp: Vec<_> = report.records.iter().map(|record| {
        let outcome = match &record.outcome {
            TunFlowOutcome::Relayed(report) => json!({"kind":"relayed","result":format!("{:?}",report.result),
                "uplink_committed_bytes":report.counters.uplink.committed_bytes,
                "downlink_committed_bytes":report.counters.downlink.committed_bytes,
                "grpc_parent_generation":report.io.grpc_parent_generation,
                "upload_end":format!("{:?}",report.upload_end),
                "grpc_request_end":matches!(report.upload_end,Some(VlessRawUploadEnd::GrpcRequestEndStream{..})),
                "grpc_completion":report.io.grpc_response_completion.as_ref().map(|result|format!("{result:?}")),
                "ws_closure":report.io.ws_closure.as_ref().map(|closure|json!({
                    "local_close":closure.local_close.is_some(),"peer_close":closure.peer_close.is_some(),
                    "protocol_closed":closure.protocol_closed_at.is_some(),"retired":closure.retired_at.is_some(),
                    "first_failure":closure.first_failure.as_ref().map(|f|format!("{f:?}")),
                    "retirement_error":closure.retirement_error.as_ref().map(|e|format!("{e:?}")),
                })),
                "close_error":report.close_error.map(|error|format!("{error:?}"))
            }),
            other => json!({"kind":"non-relayed","result":format!("{other:?}")}),
        };
        json!({"id":record.id,"source":record.source.to_string(),"target":record.destination.to_string(),
            "outbound_index":record.outbound_index,"lease_id":record.network_lease_id,
            "protocol_session_id":record.protocol_session_id,"outcome":outcome})
    }).collect();
    let udp: Vec<_> = report.udp.records.iter().map(|record|json!({
        "id":record.id,"source":record.source.to_string(),"target":record.destination.to_string(),
        "outbound_index":record.outbound_index,"lease_id":record.network_lease_id,
        "sent_datagrams":record.sent_datagrams,"received_datagrams":record.received_datagrams,
        "end":format!("{:?}",record.end)
    })).collect();
    let g = report.grpc.unwrap();
    let d = &report.udp.snapshot;
    let t = &report.snapshot;
    let result = json!({"schema":"stage19-local-result-v1","one_core":true,
        "source_qualification_claimed":false,"tcp_records":tcp,"udp_records":udp,
        "cleanup":{"clean":report.cleanup_clean,"network_active_leases":report.network_active_leases,
            "registry_entries":report.registry_entries,"raw_io":report.raw_io,
            "drain_timed_out":report.drain_timed_out,"shutdown_bound_exceeded":report.shutdown_bound_exceeded,
            "packet_error":report.packet_error.map(|error|format!("{error:?}")),
            "tcp_active":t.active,"tcp_tasks_started":t.tasks_started,"tcp_tasks_finished":t.tasks_finished,
            "tcp_tasks_joined":t.tasks_joined,"tcp_task_panics":t.task_panics,"tcp_records_dropped":t.records_dropped,
            "udp_active":d.active_sessions,"udp_sockets":d.active_sockets,"udp_queued_bytes":d.queued_bytes,
            "udp_queued_datagrams":d.queued_datagrams,"udp_tasks_started":d.tasks_started,
            "udp_tasks_finished":d.tasks_finished,"udp_tasks_joined":d.tasks_joined,
            "udp_task_panics":d.task_panics,"udp_records_dropped":d.records_dropped,
            "grpc_physical_connections":g.physical_connections,"grpc_active_streams":g.active_streams,
            "grpc_buffered_bytes":g.buffered_wire_and_data_bytes,"grpc_h2_connections_created":g.h2_connections_created,
            "grpc_parent_tasks_started":g.parent_tasks_started,"grpc_parent_tasks_finished":g.parent_tasks_finished,
            "grpc_parent_tasks_joined":g.parent_tasks_joined,"grpc_parent_panics":g.parent_task_panics,
            "grpc_pending_admission":g.pending_admission,"grpc_pending_reservations":g.pending_stream_reservations,
            "anytls_pool":anytls_counters(&report.anytls_pool)},
        "DUT_forced_termination":false,"natural_Core_join":true});
    save(&root.join("RESULT.json"), &result);
    singbox.stop(&root.join("singbox"));
    xray.stop(&root.join("xray"));
    assert!(report.cleanup_clean, "{report:#?}");
    assert!(report.records.iter().any(|record| matches!(&record.outcome,
        TunFlowOutcome::Relayed(report) if report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed))));
    assert_eq!(
        g.h2_connections_created, 1,
        "persistent gRPC physical parent"
    );
    assert_eq!(g.streams_opened, 1, "persistent gRPC logical stream");
    assert_eq!(causal["complete"], true, "complete local event evidence");
    assert_eq!(causal["summary"]["dropped_events"], 0);
}
