// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registered ordinary TLS Core coverage for the existing A9 network boundary.
use super::{fixture::*, runtime_api::*};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::FirstAddress;

const DOMAIN: &str = "target.test";
const OBSERVE_LATE: Duration = Duration::from_millis(100);

fn require(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

struct CountingPolicy {
    deny_freedom: bool,
    events: Mutex<Vec<Value>>,
}

impl CountingPolicy {
    fn new(deny_freedom: bool) -> Arc<Self> {
        Arc::new(Self {
            deny_freedom,
            events: Mutex::new(Vec::new()),
        })
    }

    fn events(&self) -> Vec<Value> {
        self.events.lock().unwrap().clone()
    }

    fn platform(self: &Arc<Self>) -> PlatformNetwork {
        PlatformNetwork::new(
            Arc::clone(self),
            PlatformNetworkCoverage::none()
                .with(PlatformNetworkPurpose::FreedomTcp)
                .with(PlatformNetworkPurpose::VlessRawTcp)
                .with(PlatformNetworkPurpose::DnsClassicUdp)
                .with(PlatformNetworkPurpose::DnsTcp),
        )
    }
}

impl PlatformSocketPolicy for CountingPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        let local = socket.local_addr().ok().flatten();
        let before_bind =
            local.is_none_or(|address| address.port() == 0 && address.ip().is_unspecified());
        let ipv4 = descriptor.family() == PlatformAddressFamily::Ipv4;
        let denied =
            self.deny_freedom && descriptor.purpose() == PlatformNetworkPurpose::FreedomTcp;
        let mut events = self.events.lock().unwrap();
        if events.len() >= 16 {
            return Err(PlatformPolicyError::Denied);
        }
        events.push(json!({"purpose":format!("{:?}",descriptor.purpose()),"local_before_protect":local,"before_bind":before_bind,"ipv4":ipv4,"denied":denied}));
        if denied || !before_bind || !ipv4 {
            Err(PlatformPolicyError::Denied)
        } else {
            Ok(())
        }
    }
}

fn server_plan(material: &Material) -> Result<(SocketAddr, Value), String> {
    let (reservation, address) = listener()?;
    let value = server_config(address, material);
    drop(reservation);
    Ok((address, value))
}

fn hosts(value: &mut Value) {
    value["dns"] = json!({
        "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {"target.test": "127.0.0.1"}}}],
        "final": "hosts"
    });
}

fn configured_server(
    value: &Value,
    address: SocketAddr,
    counting: &Arc<CountingPolicy>,
    policy: CoreHostPolicy,
) -> Result<CoreOwner, String> {
    let platform = counting.platform();
    let plan = parse_native_config_json(&value.to_string()).map_err(err)?;
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform.clone(), policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .map_err(err)?;
    require(
        platform.report() == PlatformNetworkReport::default(),
        "prepare created a platform socket",
    )?;
    drop(TcpListener::bind(address).map_err(err)?);
    let core = prepared.start().map_err(err)?;
    Ok(CoreOwner {
        address: core.listener_addrs()[0],
        control: core.control(),
        core: Some(core),
        resolver_queries: Arc::new(Mutex::new(Vec::new())),
    })
}

fn start_client(server: SocketAddr, material: &Material) -> Result<CoreOwner, String> {
    let (reservation, address) = listener()?;
    let value = client_config(address, server, material);
    drop(reservation);
    CoreOwner::start(&value, false)
}

fn finish_core(core: &mut CoreOwner) -> Result<Arc<CoreRunReport>, String> {
    let report = core.shutdown()?;
    require(
        !report.shutdown_bound_exceeded(),
        "Core shutdown exceeded its registered bound",
    )?;
    Ok(report)
}

fn tls_report(report: &CoreRunReport) -> Result<&TlsVlessServerRunReport, String> {
    let Some(VlessServerCoreReport::Tls(tls)) = report.native_vless_server() else {
        return Err("missing ordinary TLS server report".to_owned());
    };
    require(
        tls.tls13_handshakes() == 1
            && tls.tls_handshakes_completed() == 1
            && tls.tls_handshake_failures() == 0
            && tls.first_negotiated_alpn().is_none()
            && tls.service().worker_panics() == 0,
        "TLS server did not complete exactly one TLS1.3 handshake",
    )?;
    Ok(tls)
}

fn network_report(report: &CoreRunReport) -> Result<&ConfiguredNetworkReport, String> {
    report
        .configured_network()
        .ok_or_else(|| "configured DNS owner did not return its terminal report".to_owned())
}

fn server_evidence(report: &CoreRunReport, counting: &CountingPolicy) -> Result<Value, String> {
    let tls = tls_report(report)?;
    let dns = network_report(report)?;
    let platform = report.platform();
    let events = counting.events();
    require(
        events
            .iter()
            .all(|event| event["before_bind"] == true && event["ipv4"] == true),
        "platform protection order/family changed",
    )?;
    Ok(json!({
        "tls13_handshakes":tls.tls13_handshakes(),"vless_responses_flushed":tls.vless_responses_flushed(),
        "sessions_completed":tls.service().sessions_completed(),"sessions_started":tls.service().sessions_started(),
        "dispatch_failures":tls.service().dispatch_failures(),"handshakes_cancelled":tls.service().handshakes_cancelled(),
        "relay_failures":tls.service().relay_failures(),"close_notify_received":tls.close_notify_received(),"close_notify_sent":tls.close_notify_sent(),
        "dns":{"owner_joined":true,"commands":dns.commands_admitted(),"succeeded":dns.lookups_succeeded(),"failed":dns.lookups_failed(),"udp_queries":dns.udp_queries(),"cache_inserts":dns.cache_inserts(),"cache_hits":dns.cache_hits(),"cancelled":dns.cancelled(),"timeouts":dns.timeouts()},
        "platform":{"created":platform.sockets_created(),"policy_calls":platform.policy_calls(),"protected":platform.sockets_protected(),"bound":platform.sockets_bound(),"connects_started":platform.connects_started(),"connects_completed":platform.connects_completed(),"failures":platform.failures()},
        "protect_events":events,"cleanup_failures":report.cleanup_failures().len(),"shutdown_bound_exceeded":report.shutdown_bound_exceeded(),"report":format!("{report:?}")
    }))
}

fn client_evidence(
    records: &[CoreNativeRawSocksSessionRecord],
    positive: bool,
    dns_received: Option<Instant>,
) -> Result<Value, String> {
    require(
        records.len() == 1,
        "client must return exactly one original session record",
    )?;
    let record = &records[0];
    let facts = &record.report.io;
    require(
        facts.negotiated_tls_version == Some(0x0304)
            && facts.authenticated_at.is_some()
            && facts.request_submitted_at.is_some(),
        "client TLS authentication/VLESS submission is missing",
    )?;
    if positive {
        validate_client_records(records, 1)?;
        require(
            facts.payload_write_accepted_bytes == UP.len() as u64
                && facts.payload_read_bytes == DOWN.len() as u64,
            "client payload counters differ from exact target/application bytes",
        )?;
    } else {
        require(
            facts.response_validated_at.is_none()
                && facts.payload_read_bytes == 0
                && facts.payload_write_accepted_bytes == 0
                && facts.first_failure.is_some(),
            "network rejection was reported as successful VLESS data",
        )?;
    }
    let authenticated_before_dns = dns_received.map(|received| {
        facts
            .authenticated_at
            .is_some_and(|authenticated| authenticated <= received)
    });
    require(
        authenticated_before_dns != Some(false),
        "DNS target query preceded TLS authentication",
    )?;
    Ok(
        json!({"tls_version":facts.negotiated_tls_version,"tls_authenticated":true,"vless_submitted":true,"response_validated":facts.response_validated_at.is_some(),"response_header_bytes":facts.response_header_bytes,"up_accepted":facts.payload_write_accepted_bytes,"down_read":facts.payload_read_bytes,"authenticated_before_dns":authenticated_before_dns,"first_failure":format!("{:?}",facts.first_failure),"record":format!("{record:?}")}),
    )
}

fn no_target(listener: &TcpListener) -> Result<(), String> {
    listener.set_nonblocking(true).map_err(err)?;
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(err(error)),
        Ok(_) => Err("rejected/cancelled/expired request connected to the target".to_owned()),
    }
}

fn failed_application(mut application: TcpStream) -> Result<Value, String> {
    let mut byte = [0; 1];
    match application.read(&mut byte) {
        Ok(0) => Ok(json!({"socks_success":true,"application_bytes":0,"end":"eof"})),
        Ok(_) => Err("network negative case delivered application payload".to_owned()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Err(format!(
                "network rejection did not terminate the application: {error}"
            ))
        }
        Err(error) => Ok(
            json!({"socks_success":true,"application_bytes":0,"end":"error","error":error.to_string()}),
        ),
    }
}

struct TargetOwner {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<Value, String>>>,
}

impl TargetOwner {
    fn start() -> Result<Self, String> {
        let (listener, address) = listener()?;
        listener.set_nonblocking(true).map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + IO;
            let mut stream = loop {
                require(
                    !worker_stop.load(Ordering::Acquire),
                    "target fixture stopped before accept",
                )?;
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(err(error)),
                }
            };
            bound(&stream)?;
            let source = stream.peer_addr().map_err(err)?;
            let mut upload = Vec::new();
            stream.read_to_end(&mut upload).map_err(err)?;
            require(upload == UP, "independent target upload differs")?;
            stream.write_all(DOWN).map_err(err)?;
            stream.shutdown(Shutdown::Write).map_err(err)?;
            Ok(
                json!({"peer":source,"peer_ip":source.ip().to_string(),"up_bytes":upload.len(),"up_sha256":sha256(&upload),"down_bytes":DOWN.len(),"down_sha256":sha256(DOWN),"upload_eof":true,"write_shutdown":true}),
            )
        });
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    fn join(&mut self) -> Result<Value, String> {
        let value = self
            .worker
            .take()
            .ok_or("target already joined")?
            .join()
            .map_err(|_| "target worker panicked")??;
        drop(TcpListener::bind(self.address).map_err(err)?);
        Ok(
            json!({"address":self.address,"original_worker_joined":true,"listener_rebound":true,"data":value}),
        )
    }
}

impl Drop for TargetOwner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _finished = worker.join();
        }
    }
}

struct DnsQuestion {
    wire: Vec<u8>,
    received: Instant,
}
struct HeldDns {
    address: SocketAddr,
    query: mpsc::Receiver<DnsQuestion>,
    answer: Option<mpsc::SyncSender<()>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<Value, String>>>,
}

fn question_name(wire: &[u8]) -> Result<(String, usize), String> {
    require(
        wire.len() >= 17 && wire[4..6] == [0, 1],
        "DNS fixture requires one bounded question",
    )?;
    let mut cursor = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(*wire.get(cursor).ok_or("truncated DNS label")?);
        cursor += 1;
        if length == 0 {
            break;
        }
        require(length <= 63, "compressed/invalid DNS question label")?;
        let label = wire
            .get(cursor..cursor + length)
            .ok_or("truncated DNS label bytes")?;
        labels.push(std::str::from_utf8(label).map_err(err)?.to_owned());
        cursor += length;
    }
    require(
        wire.get(cursor..cursor + 4) == Some(&[0, 1, 0, 1]),
        "DNS fixture only accepts an IN A question",
    )?;
    Ok((labels.join("."), cursor + 4))
}

impl HeldDns {
    fn new() -> Result<Self, String> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(10)))
            .map_err(err)?;
        let address = socket.local_addr().map_err(err)?;
        let (publish, query) = mpsc::sync_channel(1);
        let (answer, receive_answer) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let mut buffer = [0; 1024];
            let deadline = Instant::now() + IO;
            let (length, peer) = loop {
                require(
                    !worker_stop.load(Ordering::Acquire),
                    "DNS fixture stopped before query",
                )?;
                require(
                    Instant::now() < deadline,
                    "DNS fixture query deadline expired",
                )?;
                match socket.recv_from(&mut buffer) {
                    Ok(received) => break received,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(error) => return Err(err(error)),
                }
            };
            let received = Instant::now();
            let request = buffer[..length].to_vec();
            let (name, question_end) = question_name(&request)?;
            require(name == DOMAIN, "DNS fixture refuses any other domain")?;
            publish
                .send(DnsQuestion {
                    wire: request.clone(),
                    received,
                })
                .map_err(err)?;
            receive_answer.recv().map_err(err)?;
            let mut response = request[..question_end].to_vec();
            response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            response[6..8].copy_from_slice(&1_u16.to_be_bytes());
            response[8..12].fill(0);
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            response.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            let sent = socket.send_to(&response, peer).map_err(err)?;
            require(sent == response.len(), "DNS fixture response was partial")?;
            Ok(
                json!({"question":name,"type":"A","query_bytes":request.len(),"response_bytes":sent,"peer":peer,"answer":"127.0.0.1"}),
            )
        });
        Ok(Self {
            address,
            query,
            answer: Some(answer),
            stop,
            worker: Some(worker),
        })
    }

    fn config(&self) -> Value {
        json!({
            "ipStrategy": "ipv4Only",
            "resolvers": [{
                "tag": "udp-test",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": self.address.port()},
                "ipStrategy": "ipv4Only",
                "timeoutSecs": 3
            }],
            "final": "udp-test"
        })
    }

    fn wait_query(&self) -> Result<Instant, String> {
        let question = self.query.recv_timeout(IO).map_err(err)?;
        require(
            question_name(&question.wire)?.0 == DOMAIN,
            "DNS question changed",
        )?;
        Ok(question.received)
    }

    fn release(&mut self) -> Result<Value, String> {
        self.answer
            .take()
            .ok_or("DNS response already released")?
            .send(())
            .map_err(err)?;
        let result = self
            .worker
            .take()
            .ok_or("DNS worker already joined")?
            .join()
            .map_err(|_| "DNS worker panicked")??;
        drop(UdpSocket::bind(self.address).map_err(err)?);
        Ok(
            json!({"address":self.address,"original_worker_joined":true,"original_socket_rebound":true,"wire":result}),
        )
    }
}

impl Drop for HeldDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        drop(self.answer.take());
        if let Some(worker) = self.worker.take() {
            let _finished = worker.join();
        }
    }
}

fn positive(material: &Material, source_bind: bool) -> Result<Value, String> {
    let mut dns = if source_bind {
        None
    } else {
        Some(HeldDns::new()?)
    };
    let mut target = TargetOwner::start()?;
    let counting = CountingPolicy::new(false);
    let (address, mut value) = server_plan(material)?;
    if let Some(dns) = &dns {
        value["dns"] = dns.config();
    } else {
        hosts(&mut value);
        value["outbound"][0]["dial"] = json!({"bindAddress4": "127.0.0.2"});
    }
    let mut server = configured_server(&value, address, &counting, policy())?;
    let mut client = start_client(server.address, material)?;
    let mut application = socks(client.address, target.address, true, &[])?;
    let dns_received = dns.as_ref().map(HeldDns::wait_query).transpose()?;
    let dns_wire = dns.as_mut().map(HeldDns::release).transpose()?;
    application.write_all(UP).map_err(err)?;
    application.shutdown(Shutdown::Write).map_err(err)?;
    let mut response = Vec::new();
    application.read_to_end(&mut response).map_err(err)?;
    require(response == DOWN, "TLS Core downlink differs")?;
    drop(application);
    let target_result = target.join()?;
    wait_client_sessions(&client, 1)?;
    let client_report = finish_core(&mut client)?;
    let server_report = finish_core(&mut server)?;
    let records = client.control.drain_native_raw_socks_sessions();
    let client_result = client_evidence(&records, true, dns_received)?;
    let tls = tls_report(&server_report)?;
    require(
        tls.service().sessions_completed() == 1
            && tls.service().relay_failures() == 0
            && tls.vless_responses_flushed() == 1,
        "TLS server successful session did not finish cleanly",
    )?;
    let network = network_report(&server_report)?;
    require(
        network.lookups_succeeded() == 1,
        "configured resolver was not the target DNS owner",
    )?;
    require(
        server_report.platform().connects_completed() == 1,
        "target connection did not use the platform owner",
    )?;
    if source_bind {
        require(
            target_result["data"]["peer_ip"] == "127.0.0.2"
                && server_report.platform().sockets_bound() == 1,
            "literal source bind was not observed at the target",
        )?;
        require(
            network.udp_queries() == 0,
            "configured hosts escaped to wire DNS",
        )?;
    } else {
        require(
            network.udp_queries() == 1 && network.cache_inserts() == 1,
            "configured UDP DNS did not complete/cache exactly one lookup",
        )?;
    }
    Ok(
        json!({"roles":"Rust Core TLS client -> Rust Core TLS server -> independent target","prepare_zero_effects":true,"client":client_result,"client_report":format!("{client_report:?}"),"server":server_evidence(&server_report,&counting)?,"target":target_result,"dns_fixture":dns_wire,"all_owners_stopped":true}),
    )
}

fn platform_denied(material: &Material) -> Result<Value, String> {
    let (target, target_address) = listener()?;
    let counting = CountingPolicy::new(true);
    let (address, mut value) = server_plan(material)?;
    hosts(&mut value);
    let mut server = configured_server(&value, address, &counting, policy())?;
    let mut client = start_client(server.address, material)?;
    let application = socks(client.address, target_address, true, &[])?;
    let application_result = failed_application(application)?;
    wait_client_sessions(&client, 1)?;
    let client_report = finish_core(&mut client)?;
    let report = finish_core(&mut server)?;
    no_target(&target)?;
    let records = client.control.drain_native_raw_socks_sessions();
    let tls = tls_report(&report)?;
    require(
        tls.vless_responses_flushed() == 0 && tls.service().dispatch_failures() == 1,
        "denied route did not fail before VLESS response",
    )?;
    require(
        network_report(&report)?.lookups_succeeded() == 1,
        "denial must follow configured domain resolution",
    )?;
    let platform = report.platform();
    require(
        platform.policy_calls() == 1
            && platform.sockets_protected() == 0
            && platform.connects_started() == 0
            && platform.connects_completed() == 0,
        "platform denial allowed protection/bind/connect",
    )?;
    drop(target);
    drop(TcpListener::bind(target_address).map_err(err)?);
    Ok(
        json!({"application":application_result,"client":client_evidence(&records,false,None)?,"client_report":format!("{client_report:?}"),"server":server_evidence(&report,&counting)?,"target_connections":0,"target_listener_rebound":true,"all_owners_stopped":true}),
    )
}

fn late_dns_cancel(material: &Material) -> Result<Value, String> {
    let mut dns = HeldDns::new()?;
    let (target, target_address) = listener()?;
    let counting = CountingPolicy::new(false);
    let (address, mut value) = server_plan(material)?;
    value["dns"] = dns.config();
    let mut server = configured_server(&value, address, &counting, policy())?;
    let mut client = start_client(server.address, material)?;
    let application = socks(client.address, target_address, true, &[])?;
    let received = dns.wait_query()?;
    no_target(&target)?;
    let stopped = Instant::now();
    let report = finish_core(&mut server)?;
    let shutdown_elapsed = stopped.elapsed();
    require(
        shutdown_elapsed < Duration::from_secs(2),
        "cancelled configured DNS/Core did not stop within 2s",
    )?;
    let dns_result = dns.release()?;
    thread::sleep(OBSERVE_LATE);
    no_target(&target)?;
    let application_result = failed_application(application)?;
    wait_client_sessions(&client, 1)?;
    let client_report = finish_core(&mut client)?;
    let records = client.control.drain_native_raw_socks_sessions();
    let network = network_report(&report)?;
    require(
        network.cancelled() >= 1
            && network.lookups_succeeded() == 0
            && network.cache_inserts() == 0,
        "late DNS cancellation published a successful/cache result",
    )?;
    require(
        report.platform().connects_started() == 0,
        "cancelled DNS launched a target connection",
    )?;
    drop(target);
    drop(TcpListener::bind(target_address).map_err(err)?);
    Ok(
        json!({"application":application_result,"client":client_evidence(&records,false,Some(received))?,"client_report":format!("{client_report:?}"),"server":server_evidence(&report,&counting)?,"dns_fixture":dns_result,"shutdown_ms":shutdown_elapsed.as_millis(),"target_connections_before_and_after_late_answer":0,"all_owners_stopped":true}),
    )
}

fn deadline_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_millis(800), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(1), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}

fn strict_client(material: &Material) -> Result<rustls::ClientConnection, String> {
    use rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(material.root_der.clone()))
        .map_err(err)?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(err)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("localhost").map_err(err)?,
    )
    .map_err(err)
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the frozen handshake, original deadline, late DNS and owner timeline in one test case"
)]
fn shared_deadline(material: &Material) -> Result<Value, String> {
    let mut dns = HeldDns::new()?;
    let (target, target_address) = listener()?;
    let counting = CountingPolicy::new(false);
    let (address, mut value) = server_plan(material)?;
    value["dns"] = dns.config();
    let mut server = configured_server(&value, address, &counting, deadline_policy())?;
    let mut tls = strict_client(material)?;
    let started = Instant::now();
    let mut socket = TcpStream::connect_timeout(&server.address, IO).map_err(err)?;
    bound(&socket)?;
    while tls.wants_write() {
        require(
            tls.write_tls(&mut socket).map_err(err)? > 0,
            "ClientHello write was empty",
        )?;
    }
    thread::sleep(Duration::from_millis(600));
    while tls.is_handshaking() {
        tls.complete_io(&mut socket).map_err(err)?;
    }
    let authenticated = Instant::now();
    let handshake_elapsed = authenticated.duration_since(started);
    require(
        tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "controlled client did not negotiate TLS1.3",
    )?;
    require(
        handshake_elapsed >= Duration::from_millis(500)
            && handshake_elapsed < Duration::from_millis(900),
        "controlled TLS timing precondition fell outside 500..900ms",
    )?;
    let client_core = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "raw",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": server.address.port()},
                "settings": {"uuid": UUID}
            }],
            "route": {"final": "raw"}
        })
        .to_string(),
    )
    .map_err(err)?;
    let OutboundProtocolPlan::Vless(client_plan) = client_core.outbounds()[0].protocol() else {
        return Err("expected VLESS outbound plan".to_owned());
    };
    let outbound = VlessOutboundRuntime::from_plan(client_plan).map_err(err)?;
    let pending = outbound
        .send_request(
            rustls::StreamOwned::new(tls, socket),
            weneed_vless_wire::Destination {
                address: weneed_vless_wire::Address::Domain(DOMAIN.to_owned()),
                port: target_address.port(),
            },
        )
        .map_err(err)?;
    let received = dns.wait_query()?;
    require(
        received >= authenticated,
        "deadline DNS preceded TLS completion",
    )?;
    let failure = match pending.read_response() {
        Err(error) => error.to_string(),
        Ok(_) => return Err("held DNS produced a successful VLESS response".to_owned()),
    };
    let failed_elapsed = started.elapsed();
    require(
        failed_elapsed >= Duration::from_millis(850)
            && failed_elapsed < Duration::from_millis(1400),
        "TLS + DNS did not share the original 1000ms deadline (failure outside 850..1400ms)",
    )?;
    no_target(&target)?;
    thread::sleep(
        (started + Duration::from_millis(1700)).saturating_duration_since(Instant::now()),
    );
    let answer_elapsed = started.elapsed();
    let dns_result = dns.release()?;
    thread::sleep(OBSERVE_LATE);
    no_target(&target)?;
    let report = finish_core(&mut server)?;
    let network = network_report(&report)?;
    require(
        network.timeouts() >= 1 && network.lookups_succeeded() == 0 && network.cache_inserts() == 0,
        "expired DNS published success/cache or lacked timeout evidence",
    )?;
    require(
        report.platform().connects_started() == 0,
        "expired DNS caused a target dial",
    )?;
    let server_tls = tls_report(&report)?;
    require(
        server_tls.vless_responses_flushed() == 0 && server_tls.service().sessions_started() == 0,
        "expired establishment began an application relay",
    )?;
    drop(target);
    drop(TcpListener::bind(target_address).map_err(err)?);
    Ok(
        json!({"client_role":"controlled strict rustls TLS1.3","server_role":"real Core TLS server","establishment_budget_ms":1000,"client_hello_hold_ms":600,"tls_complete_ms":handshake_elapsed.as_millis(),"dns_query_ms":received.duration_since(started).as_millis(),"vless_failure_ms":failed_elapsed.as_millis(),"vless_failure":failure,"late_dns_answer_ms":answer_elapsed.as_millis(),"server":server_evidence(&report,&counting)?,"dns_fixture":dns_result,"target_connections_before_and_after_late_answer":0,"controlled_client_dropped":true,"all_owners_stopped":true}),
    )
}

pub(super) fn run() -> Result<(), String> {
    let selected = std::env::var("WENEED_RAW_TLS_NETWORK").map_err(err)?;
    require(
        [
            "configured-dns",
            "platform-deny",
            "source-bind",
            "late-dns-cancel",
            "shared-deadline",
        ]
        .contains(&selected.as_str()),
        "unknown registered network case",
    )?;
    let directory = case_directory()?;
    let material = Material::generate(&directory)?;
    let result = match selected.as_str() {
        "configured-dns" => positive(&material, false),
        "source-bind" => positive(&material, true),
        "platform-deny" => platform_denied(&material),
        "late-dns-cancel" => late_dns_cancel(&material),
        "shared-deadline" => shared_deadline(&material),
        _ => unreachable!("selection validated above"),
    };
    save(
        &directory.join("result.json"),
        &json!({"case":selected,"pass":result.is_ok(),"error":result.as_ref().err(),"facts":result.as_ref().ok()}),
    )?;
    result.map(|_| ())
}
