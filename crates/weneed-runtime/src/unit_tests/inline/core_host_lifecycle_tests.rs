// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "transport-xhttp")]
use rustls::RootCertStore;
#[cfg(feature = "transport-xhttp")]
use rustls::client::WebPkiServerVerifier;
#[cfg(feature = "transport-xhttp")]
use crate::RealityClientDeadlinePolicy;
#[cfg(feature = "transport-xhttp")]
use super::CoreVlessClientConfig;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::{
    NetworkAdmissionError, NetworkAuthority, NetworkPath, NetworkSource, NetworkSourceSnapshot,
    PathId, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    PlatformNetworkReport, PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy,
    PlatformSocketRef, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

use super::{
    ConfiguredCoreInstanceBuilder, CoreControl, CoreHostPolicy, CoreHostPolicyError,
    CoreInstanceBuilder, CoreLifecycleState, CorePrepareError,
    CoreStartFailure, CoreSupervisorSpawner, CoreSupervisorTask,
    CoreWaitError, PreparedCorePlan,
};

use super::CoreShared;

#[path = "management_event_history.rs"]
mod management_event_history;

const TEST_POLL: Duration = Duration::from_millis(10);
const TEST_TIMEOUT: Duration = Duration::from_secs(3);

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal-target Core tests must not resolve")
    }
}

#[cfg(feature = "transport-xhttp")]
struct PanickingResolver;

#[cfg(feature = "transport-xhttp")]
impl Resolver for PanickingResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("intentional Core startup resolver panic")
    }
}

#[cfg(feature = "transport-xhttp")]
struct GatedRegistration {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}

#[cfg(feature = "transport-xhttp")]
impl crate::NetworkSource for GatedRegistration {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, crate::NetworkSourceError> {
        Ok(NetworkSourceSnapshot {
            source_epoch: 1, accepted_sequence: 1, default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(PathId(1), None)], resolver_view: 1,
        })
    }
    fn stop(&self) {}
}

#[cfg(feature = "transport-xhttp")]
impl crate::NetworkChangeSource for GatedRegistration {
    fn register(&self, _: crate::NetworkChangeNotifier) -> Result<(), crate::NetworkSourceError> {
        self.entered.wait();
        self.release.wait();
        Ok(())
    }
    fn reconcile(&self, _: bool) -> Result<NetworkSourceSnapshot, crate::NetworkSourceError> {
        self.snapshot()
    }
    fn pending_registrations(&self) -> usize { 0 }
}

#[derive(Default)]
struct RecordingPolicy {
    descriptors: Mutex<Vec<PlatformSocketDescriptor>>,
}

impl RecordingPolicy {
    fn descriptors(&self) -> Vec<PlatformSocketDescriptor> {
        super::lock_recover(&self.descriptors).clone()
    }
}

impl PlatformSocketPolicy for RecordingPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        let local = socket.local_addr().unwrap_or(None);
        assert!(local.is_none_or(|address| address.port() == 0));
        super::lock_recover(&self.descriptors).push(descriptor);
        Ok(())
    }
}

struct FailingSupervisorSpawner;

impl CoreSupervisorSpawner for FailingSupervisorSpawner {
    fn spawn(
        &self,
        task: CoreSupervisorTask,
    ) -> Result<thread::JoinHandle<()>, std::io::ErrorKind> {
        drop(task);
        Err(std::io::ErrorKind::Other)
    }
}

struct CancellingSupervisorSpawner {
    control: CoreControl,
}

impl CoreSupervisorSpawner for CancellingSupervisorSpawner {
    fn spawn(
        &self,
        task: CoreSupervisorTask,
    ) -> Result<thread::JoinHandle<()>, std::io::ErrorKind> {
        self.control.request_shutdown();
        thread::Builder::new()
            .name("weneed-core-cancelling-test".to_owned())
            .spawn(task)
            .map_err(|error| error.kind())
    }
}

fn listener_policy() -> SocksListenerPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_millis(500), TEST_POLL).unwrap();
    let session =
        SocksSessionPolicy::new(handshake, Duration::from_millis(750), TEST_POLL).unwrap();
    SocksListenerPolicy::new(8, 16, TEST_POLL, Duration::from_secs(1), session).unwrap()
}

fn core_policy() -> CoreHostPolicy {
    CoreHostPolicy::new(
        8,
        listener_policy(),
        TEST_POLL,
        TEST_POLL,
        Duration::from_secs(2),
    )
    .unwrap()
}

fn dynamic_listener() -> (TcpListener, SocketAddr) {
    let listener = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn blackhole_config(addrs: &[SocketAddr], tags: &[&str]) -> CoreConfigPlan {
    config_with_outbound_and_route(
        addrs,
        tags,
        r#"{"protocol":"direct","tag":"direct"}"#,
        r#"{"rules":[{"action":{"type":"reject"}}]}"#,
        None,
    )
}

fn direct_config(addrs: &[SocketAddr], tags: &[&str]) -> CoreConfigPlan {
    config_with_outbound_and_route(
        addrs,
        tags,
        r#"{"protocol":"direct","tag":"direct"}"#,
        r#"{"final":"direct"}"#,
        None,
    )
}

fn configured_hosts_config(
    listener: SocketAddr,
    outbound: &str,
    route: &str,
    domain: &str,
) -> CoreConfigPlan {
    let extra = format!(
        r#", "dns":{{"resolvers":[{{"tag":"hosts","type":"hosts","settings":{{"entries":{{"{domain}":"127.0.0.1"}}}}}}],"final":"hosts"}}"#
    );
    config_with_outbound_and_route(&[listener], &["local"], outbound, route, Some(&extra))
}

fn configured_classic_config(listener: SocketAddr, outbound: &str, route: &str) -> CoreConfigPlan {
    config_with_outbound_and_route(
        &[listener],
        &["local"],
        outbound,
        route,
        Some(r#", "dns":{"resolvers":[{"tag":"r","type":"udp","server":{"address":"127.0.0.1","port":53}}],"final":"r"}"#),
    )
}

fn configured_classic_at_config(
    listener: SocketAddr,
    outbound: &str,
    route: &str,
    dns: SocketAddr,
) -> CoreConfigPlan {
    let extra = format!(
        r#", "dns":{{"ipStrategy":"ipv4Only","timeoutSecs":5,"resolvers":[{{"tag":"r","type":"udp","server":{{"address":"{}","port":{}}}}}],"final":"r"}}"#,
        dns.ip(),
        dns.port()
    );
    config_with_outbound_and_route(&[listener], &["local"], outbound, route, Some(&extra))
}

#[cfg(feature = "transport-xhttp")]
fn vless_config(listener: SocketAddr) -> CoreConfigPlan {
    let outbound = vless_outbound("127.0.0.1");
    config_with_outbound(&[listener], &["local"], &outbound, None)
}

#[cfg(feature = "transport-xhttp")]
fn vless_outbound(address: &str) -> String {
    format!(
        r#"{{
            "protocol":"vless","tag":"proxy",
            "server":{{"address":"{address}","port":8443}},
            "settings":{{
                "uuid":"00112233-4455-6677-8899-aabbccddeeff"
            }},
            "transport":{{
                "type":"xhttp",
                "settings":{{
                    "httpVersion":"h2",
                    "mode":"stream-one","host":"front.example","path":"/api"
                }}
            }},
            "security":{{
                "type":"reality",
                "settings":{{
                    "fingerprint":"chrome","serverName":"reality.example",
                    "publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "shortId":"1020304050607080"
                }}
            }}
        }}"#,
    )
}

#[cfg(feature = "transport-xhttp")]
fn vless_client_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(1),
        Duration::from_millis(500),
        Duration::from_millis(500),
        TEST_POLL,
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [0, 0, 1], provider, verifier)
}

fn config_with_outbound_json(
    addrs: &[SocketAddr],
    tags: &[&str],
    outbound: &str,
    route: &str,
    extra: Option<&str>,
) -> String {
    assert_eq!(addrs.len(), tags.len());
    let inbounds = addrs
        .iter()
        .zip(tags)
        .map(|(address, tag)| {
            format!(
                r#"{{"protocol":"socks","tag":"{tag}","listen":{{"address":"{}","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}"#,
                address.ip(),
                address.port()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},"inbound":[{inbounds}],"outbound":[{outbound}],"route":{route}{}}}"#,
        extra.unwrap_or_default()
    )
}

fn config_with_outbound_and_route(
    addrs: &[SocketAddr],
    tags: &[&str],
    outbound: &str,
    route: &str,
    extra: Option<&str>,
) -> CoreConfigPlan {
    parse_native_config_json(&config_with_outbound_json(
        addrs, tags, outbound, route, extra,
    ))
    .unwrap()
}

fn config_with_outbound(
    addrs: &[SocketAddr],
    tags: &[&str],
    outbound: &str,
    extra: Option<&str>,
) -> CoreConfigPlan {
    let val: serde_json::Value = serde_json::from_str(outbound).unwrap();
    let tag = val["tag"].as_str().unwrap_or("direct");
    config_with_outbound_and_route(
        addrs,
        tags,
        outbound,
        &format!(r#"{{"final":"{tag}"}}"#),
        extra,
    )
}

fn vmess_config(addrs: &[SocketAddr], tags: &[&str]) -> CoreConfigPlan {
    config_with_outbound(
        addrs,
        tags,
        r#"{
            "protocol":"vmess","tag":"proxy",
            "server":{"address":"node.invalid","port":443},
            "settings":{
                "uuid":"00112233-4455-6677-8899-aabbccddeeff",
                "cipher":"aes-128-gcm"
            },
            "security":{"type":"none"}
        }"#,
        None,
    )
}

#[test]
fn vmess_preparation_preserves_the_listener_without_dns_or_socket_effects() {
    let listener = "127.0.0.1:1080".parse().unwrap();
    let platform = PlatformNetwork::default();
    let prepared = prepare(vmess_config(&[listener], &["local"]), platform.clone()).unwrap();
    assert_eq!(prepared.listener_addrs(), &[listener]);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

fn prepare(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
) -> Result<PreparedCorePlan, CorePrepareError> {
    CoreInstanceBuilder::new(config, NeverResolver, FirstAddress, platform, core_policy())
        .prepare()
}

#[cfg(feature = "transport-xhttp")]
fn prepare_xhttp<R: Resolver + Send + Sync + 'static>(
    config: CoreConfigPlan, resolver: R, platform: PlatformNetwork,
    client: Option<CoreVlessClientConfig>,
) -> Result<PreparedCorePlan, CorePrepareError> {
    let builder = CoreInstanceBuilder::new(config, resolver, FirstAddress, platform, core_policy());
    if let Some(client) = client {
        builder.with_vless_client(client).prepare()
    } else {
        builder.prepare()
    }
}

#[test]
fn default_core_prepares_native_without_socket_effects() {
    let listener = "127.0.0.1:1080".parse().unwrap();
    let policy = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(Arc::clone(&policy), PlatformNetworkCoverage::all());
    let prepared = CoreInstanceBuilder::new(
        blackhole_config(&[listener], &["local"]),
        NeverResolver,
        FirstAddress,
        platform.clone(),
        core_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
    assert!(
        policy.descriptors().is_empty(),
        "expected no descriptors, got: {:?}",
        policy.descriptors()
    );
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn native_plain_h1_prepares_its_packet_endpoint_without_effects() {
    let listener = "127.0.0.1:1080".parse().unwrap();
    let outbound = r#"{
        "protocol":"vless","tag":"native-compatible",
        "server":{"address":"127.0.0.1","port":19080},
        "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
        "transport":{"type":"xhttp","settings":{
            "httpVersion":"h1",
            "host":"example.com","path":"/xhttp/","mode":"packet-up",
            "headers":{"User-Agent":"curl"},
            "placement":{"uplinkData":{"in":"body"}},
            "xmux":{"maxEntries":1,"maxRequests":100000}
        }}
    }"#;
    let configuration = config_with_outbound(&[listener], &["local"], outbound, None);
    let policy = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(Arc::clone(&policy), PlatformNetworkCoverage::all());
    let client = vless_client_config();
    let outbound = &configuration.outbounds()[0];
    assert!(crate::xhttp_h1_packet_outbound::uses_native_upload(outbound));
    assert!(!crate::xhttp_h2_outbound::uses_native_upload(outbound));
    crate::xhttp_h1_packet_outbound::Client::prepare(outbound.stream().unwrap()).unwrap();
    let prepared = prepare_xhttp(configuration, NeverResolver, platform.clone(), Some(client)).unwrap();
    assert_eq!(prepared.listener_addrs(), &[listener]);
    assert!(
        policy.descriptors().is_empty(),
        "expected no descriptors, got: {:?}",
        policy.descriptors()
    );
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn browser_tls_core_prepares_native_h1_h2_from_formal_json() {
    let listener = "127.0.0.1:1080".parse().unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::all(),
    );
    for fingerprint in ["chrome", "firefox", "safari", "golang"] {
        for (alpn, mode, http1) in [
            ("http/1.1", "packet-up", true),
            ("h2", "packet-up", false),
            ("h2", "stream-one", false),
            ("h2", "stream-up", false),
            ("h2", "auto", false),
        ] {
            let http_version = if http1 { "h1" } else { "h2" };
            let outbound = serde_json::json!({
                "protocol": "vless",
                "tag": "browser-profile",
                "server": {"address": "127.0.0.1", "port": 19080},
                "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "edge.example",
                        "fingerprint": fingerprint,
                        "alpn": [alpn]
                    }
                },
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": http_version,
                        "host": "front.example",
                        "path": "/xhttp/",
                        "mode": mode,
                        "headers": {"User-Agent": "curl"}
                    }
                }
            })
            .to_string();
            let config = config_with_outbound(&[listener], &["local"], &outbound, None);
            let client = vless_client_config();
            let outbound = &config.outbounds()[0];
            assert_eq!(crate::xhttp_h1_packet_outbound::uses_native_upload(outbound), http1);
            assert_eq!(crate::xhttp_h2_outbound::uses_native_upload(outbound), !http1);
            if http1 {
                crate::xhttp_h1_packet_outbound::Client::prepare(outbound.stream().unwrap()).unwrap();
            } else {
                crate::xhttp_h2_outbound::UploadPlan::prepare(outbound.stream().unwrap()).unwrap();
            }
            CoreInstanceBuilder::new(
                config,
                NeverResolver,
                FirstAddress,
                platform.clone(),
                core_policy(),
            )
            .with_vless_client(client)
            .prepare()
            .unwrap();
        }
    }
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[cfg(feature = "tun-tcp")]
#[test]
fn dns_worker_completion_distinguishes_shutdown_from_early_exit() {
    use super::plan_raw_and_dispatch::EmptyCoreDispatcherReportSource;
    use crate::config_driven_dns::{
        prepare_dns_plan_with_remote_and_quic_limits, spawn_configured_network_with_platform,
    };
    use crate::dns_inbound::PreparedDnsIngress;

    let (reservation, address) = dynamic_listener();
    let config = configured_hosts_config(
        address,
        r#"{"protocol":"direct","tag":"direct"}"#,
        r#"{"final":"direct"}"#,
        "dns-worker.test",
    );
    let plan = prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(), config.quic(), config.quic_limits(),
    ).expect("prepare local DNS resolver");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("DNS completion waiter");
    let bound = Duration::from_secs(30);
    for (activate, request_after_exit) in [(false, false), (true, false), (true, true)] {
        let shared = CoreShared::new();
        super::lock_recover(&shared.state).lifecycle = CoreLifecycleState::Running;
        let platform = PlatformNetwork::default();
        let parts = spawn_configured_network_with_platform(&plan, platform.clone())
            .expect("start local DNS resolver");
        let mut owned = super::CoreOwned::new(
            Arc::new(EmptyCoreDispatcherReportSource), platform, bound, TEST_POLL,
        );
        // An empty listener set completes unexpectedly on activation. Before activation
        // only cancellation may release the worker, without a socket or timing race.
        let mut ingress = PreparedDnsIngress::new(&[], listener_policy(), plan.query_timeout())
            .expect("prepare empty ingress")
            .start(&parts.resolver, &NetworkAuthority::default(), shared.cancellation.clone())
            .expect("start DNS worker");
        assert!(!shared.cancellation.is_cancelled());
        if activate {
            ingress.activate();
        } else {
            shared.request_shutdown();
        }
        runtime.block_on(async {
            tokio::time::timeout(bound, ingress.wait_finished())
                .await
                .expect("DNS completion must follow activation or shutdown");
        });
        assert_eq!(ingress.failed(), activate);
        owned.dns_ingress = Some(ingress);
        owned.configured_network = Some(parts.owner);
        if request_after_exit {
            shared.request_shutdown();
        }
        let report = super::supervisor::run_supervisor(&shared, &mut owned);
        assert_eq!(
            report.runtime_failure(),
            activate.then_some(super::CoreRuntimeFailure::DnsListenerExited),
            "{report:?}",
        );
        assert_eq!(report.is_clean(), !activate, "{report:?}");
        assert_eq!(shared.cancellation.is_cancelled(), !activate || request_after_exit);
    }
    drop(reservation);
}

#[test]
fn native_rollback_preserves_the_first_authoritative_shutdown_instant() {
    let shared = CoreShared::new();
    let first = Instant::now();
    let later = first + Duration::from_millis(10);
    shared.observe_native_rollback_start(later);
    shared.observe_native_rollback_start(first);
    shared.observe_native_rollback_start(later);
    assert_eq!(shared.begin_stopping(), first);
    assert!(shared.native_raw_socks_snapshot().is_none());
    assert!(
        shared.drain_native_raw_socks_sessions().is_empty(),
        "expected no native SOCKS sessions"
    );
}

fn blackhole_exchange(listener: SocketAddr) {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let mut client = TcpStream::connect(listener).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.write_all(&connect_request(target)).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 2, 0, 1]);
}

fn freedom_exchange(listener: SocketAddr, target: SocketAddr) {
    let mut request = connect_request(target);
    request.extend_from_slice(b"ping");
    let mut client = TcpStream::connect(listener).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.write_all(&request).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    client.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"pong");
}

fn freedom_domain_exchange(listener: SocketAddr, domain: &str, port: u16) {
    let mut request = domain_connect_request(domain, port);
    request.extend_from_slice(b"ping");
    let mut client = TcpStream::connect(listener).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.write_all(&request).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    client.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"pong");
}

fn connect_request(target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("Core Host tests use IPv4 loopback")
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    request
}

fn domain_connect_request(domain: &str, port: u16) -> Vec<u8> {
    let length = u8::try_from(domain.len()).unwrap();
    let mut request = vec![5, 1, 0, 5, 1, 0, 3, length];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

fn spawn_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut target, _) = listener.accept().unwrap();
        target.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        target.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
        let mut payload = Vec::new();
        target.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"ping");
        target.write_all(b"pong").unwrap();
        target.shutdown(Shutdown::Write).unwrap();
    })
}

struct CountingSource {
    stops: std::sync::atomic::AtomicUsize,
}

impl NetworkSource for CountingSource {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, crate::NetworkSourceError> {
        Ok(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(PathId(1), None)],
            resolver_view: 1,
        })
    }

    fn stop(&self) {
        self.stops.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
}

fn counting_platform() -> (Arc<CountingSource>, NetworkAuthority, PlatformNetwork) {
    let source = Arc::new(CountingSource {
        stops: std::sync::atomic::AtomicUsize::new(0),
    });
    let authority = NetworkAuthority::from_source(source.clone()).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    )
    .with_network_authority(authority.clone());
    (source, authority, platform)
}

#[test]
fn normal_finish_and_start_failure_stop_authority_with_external_clones() {
    let (reservation, listener) = dynamic_listener();
    drop(reservation);
    let (source, authority, platform) = counting_platform();
    let instance = prepare(direct_config(&[listener], &["local"]), platform)
        .unwrap()
        .start()
        .unwrap();
    instance.shutdown().unwrap();
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(std::sync::atomic::Ordering::Acquire), 1);
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::Stopped
    );

    let (other_source, other_authority, _) = counting_platform();
    other_authority.begin_candidate().unwrap();
    other_authority.stop();
    assert_eq!(
        other_source
            .stops
            .load(std::sync::atomic::Ordering::Acquire),
        1
    );

    let (held_reservation, failed_listener) = dynamic_listener();
    let (failed_source, failed_authority, failed_platform) = counting_platform();
    let error = prepare(
        direct_config(&[failed_listener], &["local"]),
        failed_platform,
    )
    .unwrap()
    .start()
    .unwrap_err();
    assert!(matches!(
        error.failure(),
        CoreStartFailure::NativeRawSocks { .. }
    ));
    assert!(failed_authority.snapshot().stopped);
    assert_eq!(
        failed_source
            .stops
            .load(std::sync::atomic::Ordering::Acquire),
        1
    );
    assert_eq!(
        failed_authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::Stopped
    );
    drop(held_reservation);
}
fn relay_snapshot(sequence: u64, default: u64, paths: &[(u64, u8)]) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(default)),
        paths: paths
            .iter()
            .map(|(id, octet)| {
                NetworkPath::new(
                    PathId(*id),
                    Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, *octet))),
                )
            })
            .collect(),
        resolver_view: 1,
    }
}

fn established_socks(listener: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(listener).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.write_all(&connect_request(target)).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    client
}

#[test]
fn direct_socks_relay_retains_path_lease_until_each_relay_owner_exits() {
    let (core_reservation, core_listener) = dynamic_listener();
    drop(core_reservation);
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let (peers_tx, peers) = mpsc::sync_channel(2);
    let (first_closed_tx, first_closed) = mpsc::sync_channel(1);
    let target_worker = thread::spawn(move || {
        let mut workers = Vec::new();
        for connection_index in 0..2 {
            let (mut stream, peer) = target_listener.accept().unwrap();
            peers_tx.send(peer.ip()).unwrap();
            let first_closed = (connection_index == 0).then(|| first_closed_tx.clone());
            workers.push(thread::spawn(move || {
                loop {
                    let mut payload = [0_u8; 4];
                    match stream.read_exact(&mut payload) {
                        Ok(()) => stream.write_all(&payload).unwrap(),
                        Err(_) => break,
                    }
                }
                if connection_index == 0 {
                    let _ = first_closed.unwrap().send(());
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
    let authority =
        NetworkAuthority::from_snapshot(relay_snapshot(1, 1, &[(1, 1), (2, 2)])).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    )
    .with_network_authority(authority.clone());
    let instance = prepare(direct_config(&[core_listener], &["local"]), platform)
        .unwrap()
        .start()
        .unwrap();

    let mut first = established_socks(core_listener, target);
    assert_eq!(authority.snapshot().active_leases, 1);
    authority
        .apply_snapshot(relay_snapshot(2, 2, &[(1, 1), (2, 2)]))
        .unwrap();
    let mut second = established_socks(core_listener, target);
    assert_eq!(authority.snapshot().active_leases, 2);
    let mut observed_peers = vec![
        peers.recv_timeout(TEST_TIMEOUT).unwrap(),
        peers.recv_timeout(TEST_TIMEOUT).unwrap(),
    ];
    observed_peers.sort();
    assert_eq!(
        observed_peers,
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ]
    );

    authority
        .apply_snapshot(relay_snapshot(3, 2, &[(2, 2)]))
        .unwrap();
    let mut closed = [0_u8; 1];
    let first_result = first.read(&mut closed);
    match first_result {
        Ok(0) => {}
        Ok(count) => panic!("A disconnect returned payload bytes: {count}"),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            ) => {}
        Err(error) => panic!("A disconnect was not a real terminal error: {error:?}"),
    }
    first_closed
        .recv_timeout(TEST_TIMEOUT)
        .expect("A target relay did not exit before client release");
    second.write_all(b"ping").unwrap();
    let mut echo = [0_u8; 4];
    second.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"ping");
    drop((first, second));
    let deadline = Instant::now() + TEST_TIMEOUT;
    while authority.snapshot().active_leases != 0 && Instant::now() < deadline {
        thread::sleep(TEST_POLL);
    }
    assert_eq!(authority.snapshot().active_leases, 0);
    instance.shutdown().unwrap();
    target_worker.join().unwrap();
}
#[test]
fn policy_rejects_unbounded_parent_child_relationships() {
    assert_eq!(
        CoreHostPolicy::new(
            0,
            listener_policy(),
            TEST_POLL,
            TEST_POLL,
            Duration::from_secs(2),
        ),
        Err(CoreHostPolicyError::ZeroSocksInbounds)
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener_policy(),
            Duration::ZERO,
            TEST_POLL,
            Duration::from_secs(2),
        ),
        Err(CoreHostPolicyError::ZeroConnectPollInterval)
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener_policy(),
            TEST_POLL,
            Duration::from_secs(2),
            Duration::from_secs(2),
        ),
        Err(CoreHostPolicyError::DispatcherExceedsListenerShutdown)
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener_policy(),
            TEST_POLL,
            TEST_POLL,
            Duration::from_millis(500),
        ),
        Err(CoreHostPolicyError::ListenerExceedsCoreShutdown)
    );
}

#[test]
fn preparation_closes_tags_addresses_dns_and_outbounds_without_side_effects() {
    let (_, first) = dynamic_listener();
    let (_, second) = dynamic_listener();
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(recording.clone(), PlatformNetworkCoverage::none());

    assert!(
        parse_native_config_json(
            r#"{"general":{"schema":{"major":1,"minor":0}},"inbound":[],"outbound":[{"protocol":"direct","tag":"direct"}],"route":{"final":"direct"}}"#
        )
        .is_err()
    );

    let one_listener_policy = CoreHostPolicy::new(
        1,
        listener_policy(),
        TEST_POLL,
        TEST_POLL,
        Duration::from_secs(2),
    )
    .unwrap();
    let too_many = blackhole_config(&[first, second], &["one", "two"]);
    assert_eq!(
        CoreInstanceBuilder::new(
            too_many,
            NeverResolver,
            FirstAddress,
            platform.clone(),
            one_listener_policy,
        )
        .prepare()
        .unwrap_err(),
        CorePrepareError::TooManyInbounds { count: 2, limit: 1 }
    );

    assert!(
        parse_native_config_json(&config_with_outbound_json(
            &[first, second],
            &["same", "same"],
            r#"{"protocol":"direct","tag":"direct"}"#,
            r#"{"rules":[{"action":{"type":"reject"}}]}"#,
            None,
        ))
        .is_err()
    );

    assert!(
        parse_native_config_json(&config_with_outbound_json(
            &[first, first],
            &["one", "two"],
            r#"{"protocol":"direct","tag":"direct"}"#,
            r#"{"rules":[{"action":{"type":"reject"}}]}"#,
            None,
        ))
        .is_err()
    );

    assert!(
        parse_native_config_json(&config_with_outbound_json(
            &[first],
            &[""],
            r#"{"protocol":"direct","tag":"direct"}"#,
            r#"{"rules":[{"action":{"type":"reject"}}]}"#,
            None,
        ))
        .is_err()
    );

    let configured_dns = config_with_outbound_and_route(
        &[first],
        &["one"],
        r#"{"protocol":"direct","tag":"direct"}"#,
        r#"{"rules":[{"action":{"type":"reject"}}]}"#,
        Some(r#", "dns":{"resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"configured.test":"127.0.0.1"}}}],"final":"hosts"}"#),
    );
    assert_eq!(
        prepare(configured_dns, platform.clone()).unwrap_err(),
        CorePrepareError::ConfiguredDnsOwnerRequired
    );

    assert!(
        parse_native_config_json(&format!(
            r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"protocol":"socks","tag":"one","listen":{{"address":"{}","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[],"route":{{"rules":[{{"action":{{"type":"reject"}}}}]}}}}"#,
            first.ip(),
            first.port()
        ))
        .is_err()
    );

    assert!(matches!(
        prepare(direct_config(&[first], &["one"]), platform.clone()),
        Err(CorePrepareError::NativeRawSocks(super::CoreNativeRawSocksPrepareError::Dispatcher(
            crate::TcpDispatcherBuildError::PlatformCoverage(
                crate::PlatformNetworkError::UnsupportedPurpose {
                    purpose: PlatformNetworkPurpose::FreedomTcp,
                }
            )
        )))
    ));

    assert!(
        recording.descriptors().is_empty(),
        "expected no descriptors, got: {:?}",
        recording.descriptors()
    );
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().policy_calls(), 0);
}

#[test]
fn configured_dns_requires_explicit_owner_and_platform_coverage_before_effects() {
    let (reservation, listener) = dynamic_listener();
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(recording.clone(), PlatformNetworkCoverage::none());
    let outbound = r#"{"protocol":"direct","tag":"direct"}"#;
    let route = r#"{"rules":[{"action":{"type":"reject"}}]}"#;

    assert_eq!(
        prepare(
            configured_classic_config(listener, outbound, route),
            platform.clone()
        )
        .unwrap_err(),
        CorePrepareError::ConfiguredDnsOwnerRequired
    );
    assert!(matches!(
        ConfiguredCoreInstanceBuilder::new(
            configured_classic_config(listener, outbound, route),
            FirstAddress,
            platform.clone(),
            core_policy(),
        )
        .prepare(),
        Err(CorePrepareError::ConfiguredDnsPlatformCoverage(
            crate::PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::DnsClassicUdp,
            }
        ))
    ));
    assert!(
        recording.descriptors().is_empty(),
        "expected no descriptors, got: {:?}",
        recording.descriptors()
    );
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().policy_calls(), 0);
    drop(reservation);
}

#[test]
fn configured_dns_owner_resolves_freedom_and_joins_into_core_report() {
    let (socks_reservation, socks_addr) = dynamic_listener();
    let (target, target_addr) = dynamic_listener();
    let target_worker = spawn_target(target);
    let recording = Arc::new(RecordingPolicy::default());
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp);
    let platform = PlatformNetwork::new(recording.clone(), coverage);
    let config = configured_hosts_config(
        socks_addr,
        r#"{"protocol":"direct","tag":"direct"}"#,
        r#"{"final":"direct"}"#,
        "configured-target.test",
    );
    let prepared = ConfiguredCoreInstanceBuilder::new(
        config,
        FirstAddress,
        platform.clone(),
        core_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(platform.report().sockets_created(), 0);
    drop(socks_reservation);
    let core = prepared.start().unwrap();

    freedom_domain_exchange(
        core.listener_addrs()[0],
        "configured-target.test",
        target_addr.port(),
    );
    target_worker.join().unwrap();
    let report = core.shutdown().unwrap();

    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.dispatcher().established(), 1);
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 1);
    assert_eq!(network.lookups_succeeded(), 1);
    assert_eq!(network.lookups_failed(), 0);
    assert_eq!(network.dials_succeeded(), 0);
    assert_eq!(network.udp_queries(), 0);
    assert_eq!(report.platform().connects_completed(), 1);
    let descriptors = recording.descriptors();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].attempt_id(), 1);
    assert_eq!(descriptors[0].purpose(), PlatformNetworkPurpose::FreedomTcp);
    drop(TcpListener::bind(socks_addr).unwrap());
}

#[test]
fn two_configured_dns_cores_isolate_owners_cancellation_and_attempt_ids() {
    let (core_one_reservation, core_one_addr) = dynamic_listener();
    let (core_two_reservation, core_two_addr) = dynamic_listener();
    let (target_one, target_one_addr) = dynamic_listener();
    let (target_two, target_two_addr) = dynamic_listener();
    let target_one_worker = spawn_target(target_one);
    let target_two_worker = spawn_target(target_two);

    let policy_one = Arc::new(RecordingPolicy::default());
    let policy_two = Arc::new(RecordingPolicy::default());
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp);
    let platform_one = PlatformNetwork::new(policy_one.clone(), coverage);
    let platform_two = PlatformNetwork::new(policy_two.clone(), coverage);
    let outbound = r#"{"protocol":"direct","tag":"direct"}"#;
    let route = r#"{"final":"direct"}"#;
    let domain = "isolated-configured.test";
    let prepared_one = ConfiguredCoreInstanceBuilder::new(
        configured_hosts_config(core_one_addr, outbound, route, domain),
        FirstAddress,
        platform_one,
        core_policy(),
    )
    .prepare()
    .unwrap();
    let prepared_two = ConfiguredCoreInstanceBuilder::new(
        configured_hosts_config(core_two_addr, outbound, route, domain),
        FirstAddress,
        platform_two,
        core_policy(),
    )
    .prepare()
    .unwrap();
    drop(core_one_reservation);
    drop(core_two_reservation);
    let core_one = prepared_one.start().unwrap();
    let core_two = prepared_two.start().unwrap();

    freedom_domain_exchange(core_one_addr, domain, target_one_addr.port());
    target_one_worker.join().unwrap();
    let report_one = core_one.shutdown().unwrap();

    freedom_domain_exchange(core_two_addr, domain, target_two_addr.port());
    target_two_worker.join().unwrap();
    let report_two = core_two.shutdown().unwrap();

    for report in [&report_one, &report_two] {
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.dispatcher().established(), 1);
        let network = report.configured_network().unwrap();
        assert_eq!(network.commands_admitted(), 1);
        assert_eq!(network.lookups_succeeded(), 1);
        assert_eq!(network.lookups_failed(), 0);
        assert_eq!(network.udp_queries(), 0);
        assert_eq!(report.platform().policy_calls(), 1);
        assert_eq!(report.platform().connects_completed(), 1);
    }
    let descriptors_one = policy_one.descriptors();
    let descriptors_two = policy_two.descriptors();
    assert_eq!(descriptors_one.len(), 1);
    assert_eq!(descriptors_two.len(), 1);
    assert_eq!(descriptors_one[0].attempt_id(), 1);
    assert_eq!(descriptors_two[0].attempt_id(), 1);
    assert_eq!(
        descriptors_one[0].purpose(),
        PlatformNetworkPurpose::FreedomTcp
    );
    assert_eq!(
        descriptors_two[0].purpose(),
        PlatformNetworkPurpose::FreedomTcp
    );
    assert!(!Arc::ptr_eq(&report_one, &report_two));
    drop(TcpListener::bind(core_one_addr).unwrap());
    drop(TcpListener::bind(core_two_addr).unwrap());
}

#[test]
fn core_shutdown_cancels_active_configured_dns_before_joining_sessions() {
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dns_addr = dns.local_addr().unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (query_seen_tx, query_seen_rx) = mpsc::sync_channel(1);
    let dns_worker = thread::spawn(move || {
        let mut query = [0_u8; 512];
        let (length, _) = dns.recv_from(&mut query).unwrap();
        query_seen_tx.send(length).unwrap();
    });
    let (socks_reservation, socks_addr) = dynamic_listener();
    let recording = Arc::new(RecordingPolicy::default());
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::DnsClassicUdp)
        .with(PlatformNetworkPurpose::DnsTcp)
        .with(PlatformNetworkPurpose::FreedomTcp);
    let platform = PlatformNetwork::new(recording.clone(), coverage);
    let config = configured_classic_at_config(
        socks_addr,
        r#"{"protocol":"direct","tag":"direct"}"#,
        r#"{"final":"direct"}"#,
        dns_addr,
    );
    let prepared = ConfiguredCoreInstanceBuilder::new(
        config,
        FirstAddress,
        platform.clone(),
        core_policy(),
    )
    .prepare()
    .unwrap();
    drop(socks_reservation);
    let core = prepared.start().unwrap();
    let mut client = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    client
        .write_all(&domain_connect_request("pending-dns.test", 9))
        .unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    assert!(query_seen_rx.recv_timeout(TEST_TIMEOUT).unwrap() > 0);
    dns_worker.join().unwrap();

    let shutdown_started = Instant::now();
    let report = core.shutdown().unwrap();
    let shutdown_elapsed = shutdown_started.elapsed();
    let mut terminal = Vec::new();
    client.read_to_end(&mut terminal).unwrap();

    assert_eq!(terminal, [] as [u8; 0]);
    assert!(
        shutdown_elapsed < Duration::from_secs(1),
        "{shutdown_elapsed:?}"
    );
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let listener = &report.native_raw_socks().unwrap().snapshot;
    assert_eq!(listener.cancelled, 1, "{report:?}");
    assert_eq!(listener.session_errors, 0, "{report:?}");
    assert_eq!(listener.handshakes, 0);
    assert_eq!(listener.active, 0);
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 1);
    assert_eq!(network.cancelled(), 1);
    assert_eq!(network.timeouts(), 0);
    assert_eq!(report.platform().sockets_created(), 1);
    assert_eq!(report.platform().connects_completed(), 0);
    let descriptors = recording.descriptors();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(
        descriptors[0].purpose(),
        PlatformNetworkPurpose::DnsClassicUdp
    );
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(UdpSocket::bind(dns_addr).unwrap());
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn native_xhttp_shutdown_cancels_pending_physical_dns_and_joins() {
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dns_addr = dns.local_addr().unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (query_seen_tx, query_seen_rx) = mpsc::sync_channel(1);
    let dns_worker = thread::spawn(move || {
        let mut query = [0_u8; 512];
        let (length, _) = dns.recv_from(&mut query).unwrap();
        query_seen_tx.send(length).unwrap();
    });
    let (socks_reservation, socks_addr) = dynamic_listener();
    let recording = Arc::new(RecordingPolicy::default());
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::DnsClassicUdp)
        .with(PlatformNetworkPurpose::DnsTcp)
        .with(PlatformNetworkPurpose::RealityTcp);
    let platform = PlatformNetwork::new(recording.clone(), coverage);
    let outbound = vless_outbound("pending-reality.test");
    let config = configured_classic_at_config(
        socks_addr,
        &outbound,
        r#"{"final":"proxy"}"#,
        dns_addr,
    );
    let prepared = ConfiguredCoreInstanceBuilder::new(config, FirstAddress, platform.clone(), core_policy())
        .with_vless_client(vless_client_config()).prepare().unwrap();
    drop(socks_reservation);
    let instance = prepared.start().unwrap();
    assert_eq!(platform.report().sockets_created(), 0);
    let mut socket = TcpStream::connect(socks_addr).unwrap();
    socket.write_all(&connect_request("127.0.0.1:80".parse().unwrap())).unwrap();
    assert!(query_seen_rx.recv_timeout(TEST_TIMEOUT).unwrap() > 0);
    dns_worker.join().unwrap();
    let control = instance.control();
    control.request_shutdown();
    let report = instance.shutdown().unwrap();
    assert!(Arc::ptr_eq(&control.wait().unwrap(), &report));
    assert_eq!(report.terminal_state(), CoreLifecycleState::Stopped);
    assert!(report.native_raw_socks().unwrap().resource_cleanup_clean, "{report:?}");
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 1);
    assert_eq!(network.cancelled(), 1);
    assert_eq!(network.timeouts(), 0);
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert_eq!(report.platform().sockets_created(), 1);
    assert_eq!(report.platform().connects_completed(), 0);
    let descriptors = recording.descriptors();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(
        descriptors[0].purpose(),
        PlatformNetworkPurpose::DnsClassicUdp
    );
    drop(socket);
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(UdpSocket::bind(dns_addr).unwrap());
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn startup_shutdown_duration_begins_at_the_starting_phase_request() {
    let (reservation, listener) = dynamic_listener();
    drop(reservation);
    let config = config_with_outbound(
        &[listener],
        &["local"],
        &vless_outbound("gated-reality.test"),
        None,
    );
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(config, NeverResolver, FirstAddress, platform, core_policy())
        .with_vless_client(vless_client_config())
        .with_network_notifications(Arc::new(GatedRegistration {
            entered: Arc::clone(&entered), release: Arc::clone(&release),
        })).prepare().unwrap();
    let control = prepared.control();
    let starter = thread::spawn(move || prepared.start());
    entered.wait();

    control.request_shutdown();
    thread::sleep(Duration::from_millis(150));
    release.wait();

    let error = starter.join().unwrap().unwrap_err();
    assert_eq!(error.failure(), CoreStartFailure::Cancelled);
    let report = control.wait().unwrap();
    assert!(Arc::ptr_eq(error.report(), &report));
    assert!(
        report.shutdown_duration() >= Duration::from_millis(125),
        "startup rollback duration omitted time after the shutdown request: {report:?}"
    );
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    drop(TcpListener::bind(listener).unwrap());
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn native_xhttp_resolver_panic_is_contained_and_dial_resources_are_released() {
    let (reservation, listener) = dynamic_listener();
    let config = config_with_outbound(
        &[listener], &["local"], &vless_outbound("panic-reality.test"), None,
    );
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()), PlatformNetworkCoverage::all(),
    );
    let prepared = prepare_xhttp(config, PanickingResolver, platform, Some(vless_client_config())).unwrap();
    drop(reservation);
    let instance = prepared.start().unwrap();
    let control = instance.control();
    let mut socket = TcpStream::connect(listener).unwrap();
    socket.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    socket.write_all(&connect_request("127.0.0.1:80".parse().unwrap())).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 5);
    assert_ne!(reply[1], 0, "resolver panic must not produce a successful CONNECT");
    drop(socket);
    let report = instance.shutdown().unwrap();
    assert!(Arc::ptr_eq(&control.wait().unwrap(), &report));
    let raw = report.native_raw_socks().unwrap();
    assert_eq!(raw.snapshot.task_panics, 0);
    assert_eq!(raw.snapshot.owner_panics, 0);
    assert!(raw.resource_cleanup_clean);
    assert_eq!(report.platform().connects_completed(), 0);
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    drop(TcpListener::bind(listener).unwrap());
}

#[test]
fn configured_dns_owner_rolls_back_after_listener_bind_failure() {
    let (reservation, listener) = dynamic_listener();
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = ConfiguredCoreInstanceBuilder::new(
        configured_hosts_config(
            listener,
            r#"{"protocol":"direct","tag":"direct"}"#,
            r#"{"rules":[{"action":{"type":"reject"}}]}"#,
            "unused.test",
        ),
        FirstAddress,
        platform,
        core_policy(),
    )
    .prepare()
    .unwrap();
    let control = prepared.control();

    let error = prepared.start().unwrap_err();

    assert!(matches!(
        error.failure(),
        CoreStartFailure::NativeRawSocks { kind: std::io::ErrorKind::AddrInUse }
    ));
    let report = control.wait().unwrap();
    assert!(Arc::ptr_eq(error.report(), &report));
    assert_eq!(
        report.terminal_state(),
        CoreLifecycleState::StartFailedRolledBack
    );
    assert!(!report.native_raw_socks().unwrap().snapshot.listener_alive);
    let network = report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 0);
    assert_eq!(network.commands_rejected(), 0);
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert_eq!(report.platform().sockets_created(), 0);
    drop(reservation);
    drop(TcpListener::bind(listener).unwrap());
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn vless_endpoint_prepares_before_effects_and_shuts_down_after_listeners() {
    let (reservation, listener) = dynamic_listener();
    let covered = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp);
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(recording.clone(), covered);

    // The native builder supplies the standard client profile when no overrides are given.
    let standard = prepare_xhttp(vless_config(listener), NeverResolver, platform.clone(), None).unwrap();
    assert_eq!(standard.listener_addrs(), &[listener]);
    drop(standard);
    let uncovered = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none(),
    );
    assert!(matches!(
        prepare_xhttp(
            vless_config(listener),
            NeverResolver,
            uncovered.clone(),
            Some(vless_client_config()),
        ),
        Err(CorePrepareError::NativeRawSocks(crate::CoreNativeRawSocksPrepareError::Endpoint(crate::VlessRawPrepareError::Platform(_))))
    ));
    assert_eq!(uncovered.report().sockets_created(), 0);

    let prepared = prepare_xhttp(
        vless_config(listener),
        NeverResolver,
        platform.clone(),
        Some(vless_client_config()),
    )
    .unwrap();
    assert_eq!(platform.report().sockets_created(), 0);
    drop(reservation);
    let instance = prepared.start().unwrap();
    assert_eq!(platform.report().sockets_created(), 0);
    let report = instance.shutdown().unwrap();
    assert!(report.is_clean());
    let raw = report.native_raw_socks().unwrap();
    let tasks = raw.xhttp_tcp_tasks.expect("H2 task owner");
    assert_eq!(tasks.started, 0);
    assert_eq!(tasks.joined, 0);
    assert!(!tasks.failed);
    assert_eq!(raw.snapshot.registry_entries, 0);
    assert!(
        recording.descriptors().is_empty(),
        "expected no descriptors, got: {:?}",
        recording.descriptors()
    );
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn vless_endpoint_rolls_back_when_listener_bind_fails() {
    let (reservation, listener) = dynamic_listener();
    let covered = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp);
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(recording.clone(), covered);
    let prepared = prepare_xhttp(
        vless_config(listener),
        NeverResolver,
        platform.clone(),
        Some(vless_client_config()),
    )
    .unwrap();
    let control = prepared.control();

    let error = prepared.start().unwrap_err();

    assert!(matches!(
        error.failure(),
        CoreStartFailure::NativeRawSocks { kind: std::io::ErrorKind::AddrInUse }
    ));
    let report = control.wait().unwrap();
    assert!(Arc::ptr_eq(error.report(), &report));
    assert_eq!(
        report.terminal_state(),
        CoreLifecycleState::StartFailedRolledBack
    );
    assert!(!report.native_raw_socks().is_some_and(|r| r.snapshot.listener_alive));
    let raw = report.native_raw_socks().expect("native rollback report");
    assert_eq!(raw.snapshot.accepted, 0);
    assert_eq!(raw.snapshot.active, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert!(raw.resource_cleanup_clean);
    assert!(raw.xhttp_tcp_tasks.is_none_or(|tasks| tasks.started == 0 && tasks.joined == 0 && !tasks.failed));
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert_eq!(report.platform().sockets_created(), 0);
    assert!(
        recording.descriptors().is_empty(),
        "expected no descriptors, got: {:?}",
        recording.descriptors()
    );
    assert_eq!(
        control.status().state(),
        CoreLifecycleState::StartFailedRolledBack
    );

    drop(reservation);
    drop(TcpListener::bind(listener).unwrap());
}

#[test]
fn bind_conflict_rolls_back_every_socket_and_caches_the_start_report() {
    let (first_reservation, first) = dynamic_listener();
    let (second_reservation, second) = dynamic_listener();
    drop(first_reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = prepare(
        blackhole_config(&[first, second], &["one", "two"]),
        platform,
    )
    .unwrap();
    let control = prepared.control();
    let error = prepared.start().unwrap_err();
    assert!(matches!(
        error.failure(),
        CoreStartFailure::NativeRawSocks { kind: std::io::ErrorKind::AddrInUse }
    ));
    let waited = control.wait().unwrap();
    assert!(Arc::ptr_eq(error.report(), &waited));
    assert_eq!(
        waited.terminal_state(),
        CoreLifecycleState::StartFailedRolledBack
    );
    assert!(!waited.native_raw_socks().unwrap().snapshot.listener_alive);
    assert_eq!(waited.platform().sockets_created(), 0);
    assert_eq!(waited.cleanup_failures(), []);
    assert_eq!(
        control.status().state(),
        CoreLifecycleState::StartFailedRolledBack
    );

    let rebound = TcpListener::bind(first).unwrap();
    drop(rebound);
    drop(second_reservation);
}

#[test]
fn local_timezone_owner_joins_on_shutdown_and_start_rollback() {
    use weneed_routing_core::NativeRouteRule;

    for rollback in [false, true] {
        let (reservation, address) = dynamic_listener();
        let config = config_with_outbound_and_route(
            &[address],
            &["local"],
            r#"{"protocol":"direct","tag":"direct"}"#,
            r#"{"rules":[{"when":{"timeWindow":[{"start":"08:00","end":"17:00"}]},"action":{"type":"reject"}}],"final":"direct"}"#,
            None,
        );
        let rules = config.routing().and_then(weneed_config_adapter::RoutingPlan::native_rules)
            .expect("native time window rule");
        let env = Arc::clone(NativeRouteRule::find_shared_route_env(rules).expect("environment"));
        let slot = env.local_time().expect("local time requested");
        assert_eq!(Arc::strong_count(slot), 1);
        let platform = PlatformNetwork::new(
            Arc::new(RecordingPolicy::default()),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        let prepared = prepare(config, platform).expect("prepare local timezone");
        assert_eq!(Arc::strong_count(slot), 2, "prepared plan owns the publisher");
        drop(reservation);
        if rollback {
            let error = prepared.start_with(&FailingSupervisorSpawner).expect_err("forced rollback");
            assert!(matches!(error.failure(), CoreStartFailure::SupervisorThread { .. }));
            assert_eq!(error.report().cleanup_failures(), []);
        } else {
            let instance = prepared.start().expect("start timezone owner");
            let report = instance.shutdown().expect("stop timezone owner");
            assert!(report.cleanup_failures().is_empty(), "{report:?}");
        }
        assert_eq!(Arc::strong_count(slot), 1, "only the route environment remains");
    }
}

#[test]
fn supervisor_spawn_failure_joins_started_listener_before_returning() {
    let (reservation, address) = dynamic_listener();
    drop(reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = prepare(blackhole_config(&[address], &["one"]), platform).unwrap();
    let control = prepared.control();
    let error = prepared.start_with(&FailingSupervisorSpawner).unwrap_err();
    assert_eq!(
        error.failure(),
        CoreStartFailure::SupervisorThread {
            kind: std::io::ErrorKind::Other,
        }
    );
    let report = control.wait().unwrap();
    assert!(Arc::ptr_eq(error.report(), &report));
    let listener = &report.native_raw_socks().unwrap().snapshot;
    assert!(!listener.listener_alive);
    assert_eq!(listener.handshakes, 0);
    assert_eq!(listener.active, 0);
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let rebound = TcpListener::bind(address).unwrap();
    drop(rebound);
}

#[test]
fn shutdown_before_start_is_sticky_and_creates_no_listener() {
    let (reservation, address) = dynamic_listener();
    drop(reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = prepare(blackhole_config(&[address], &["one"]), platform).unwrap();
    let control = prepared.control();
    control.request_shutdown();
    assert!(control.status().shutdown_requested());
    let error = prepared.start().unwrap_err();
    assert_eq!(error.failure(), CoreStartFailure::Cancelled);
    let report = control.wait().unwrap();
    assert!(Arc::ptr_eq(error.report(), &report));
    assert!(report.native_raw_socks().is_none());
    let rebound = TcpListener::bind(address).unwrap();
    drop(rebound);
}

#[test]
fn shutdown_racing_starting_publishes_then_stops_the_complete_instance() {
    let (reservation, address) = dynamic_listener();
    drop(reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = prepare(blackhole_config(&[address], &["one"]), platform).unwrap();
    let control = prepared.control();
    let instance = prepared
        .start_with(&CancellingSupervisorSpawner {
            control: control.clone(),
        })
        .unwrap();
    assert!(control.status().shutdown_requested());
    assert!(matches!(
        control.status().state(),
        CoreLifecycleState::Stopping | CoreLifecycleState::Stopped
    ));
    let report = instance.wait().unwrap();
    let control_report = control.wait().unwrap();
    assert!(Arc::ptr_eq(&report, &control_report));
    assert_eq!(report.terminal_state(), CoreLifecycleState::Stopped);
    assert_eq!(report.start_failure(), None);
    assert!(!report.native_raw_socks().unwrap().snapshot.listener_alive);
    assert!(report.is_clean());
    drop(TcpListener::bind(address).unwrap());
}

#[test]
fn prepared_owner_drop_wakes_waiters_without_starting_shutdown() {
    let (reservation, address) = dynamic_listener();
    drop(reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = prepare(blackhole_config(&[address], &["one"]), platform).unwrap();
    let control = prepared.control();
    drop(prepared);
    assert_eq!(control.wait(), Err(CoreWaitError::OwnerDroppedBeforeStart));
    assert_eq!(control.status().state(), CoreLifecycleState::Prepared);
}

#[test]
fn running_owner_drop_requests_shutdown_joins_and_wakes_controls() {
    let (reservation, address) = dynamic_listener();
    drop(reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let instance = prepare(blackhole_config(&[address], &["one"]), platform)
        .unwrap()
        .start()
        .unwrap();
    let control = instance.control();
    blackhole_exchange(address);

    drop(instance);

    let first = control.wait().unwrap();
    let second = control.wait().unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.terminal_state(), CoreLifecycleState::Stopped);
    assert_eq!(first.native_raw_socks().unwrap().snapshot.active, 0);
    assert!(first.is_clean());
    drop(TcpListener::bind(address).unwrap());
}

#[test]
fn two_listeners_publish_together_and_concurrent_waiters_share_one_report() {
    let (first_reservation, first) = dynamic_listener();
    let (second_reservation, second) = dynamic_listener();
    drop(first_reservation);
    drop(second_reservation);
    let platform = PlatformNetwork::new(
        Arc::new(RecordingPolicy::default()),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = prepare(
        blackhole_config(&[first, second], &["one", "two"]),
        platform,
    )
    .unwrap();
    assert_eq!(prepared.listener_addrs(), &[first, second]);
    let instance = prepared.start().unwrap();
    assert_eq!(instance.status().state(), CoreLifecycleState::Running);
    assert_eq!(instance.listener_addrs(), &[first, second]);
    blackhole_exchange(first);
    blackhole_exchange(second);

    let barrier = Arc::new(Barrier::new(7));
    let mut waiters = Vec::new();
    for _ in 0..6 {
        let control = instance.control();
        let barrier = Arc::clone(&barrier);
        waiters.push(thread::spawn(move || {
            barrier.wait();
            control.shutdown_and_wait().unwrap()
        }));
    }
    barrier.wait();
    let reports = waiters
        .into_iter()
        .map(|waiter| waiter.join().unwrap())
        .collect::<Vec<_>>();
    let owner_report = instance.wait().unwrap();
    for report in &reports {
        assert!(Arc::ptr_eq(report, &owner_report));
    }
    assert_eq!(owner_report.terminal_state(), CoreLifecycleState::Stopped);
    assert_eq!(owner_report.native_raw_socks().unwrap().snapshot.accepted, 2);
    assert_eq!(owner_report.dispatcher().blocked(), 2);
    assert!(owner_report.is_clean());
    let counters = &owner_report.native_raw_socks().unwrap().snapshot;
    assert_eq!(counters.blocked, 2);
    assert_eq!(counters.handshakes, 0);
    assert_eq!(counters.active, 0);
    drop(TcpListener::bind(first).unwrap());
    drop(TcpListener::bind(second).unwrap());
}

#[test]
fn freedom_core_preserves_immediate_downlink_after_repeated_clean_uplink_eof() {
    const CONNECTIONS: usize = 32;

    let (core_reservation, core_addr) = dynamic_listener();
    let (target, target_addr) = dynamic_listener();
    drop(core_reservation);
    let target_worker = thread::spawn(move || {
        for _ in 0..CONNECTIONS {
            let (mut stream, _) = target.accept().unwrap();
            stream.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).unwrap();
            assert_eq!(payload, b"ping");
            stream.write_all(b"pong").unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
        }
    });

    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp);
    let platform = PlatformNetwork::new(Arc::new(RecordingPolicy::default()), coverage);
    let core = prepare(direct_config(&[core_addr], &["local"]), platform)
        .unwrap()
        .start()
        .unwrap();

    for _ in 0..CONNECTIONS {
        freedom_exchange(core_addr, target_addr);
    }
    target_worker.join().unwrap();
    let report = core.shutdown().unwrap();

    assert_eq!(report.dispatcher().established(), CONNECTIONS);
    assert_eq!(report.dispatcher().failed(), 0);
    assert_eq!(report.platform().connects_completed(), CONNECTIONS);
    assert!(report.is_clean(), "{report:?}");
    drop(TcpListener::bind(core_addr).unwrap());
    drop(TcpListener::bind(target_addr).unwrap());
}

#[test]
fn two_core_instances_isolate_policy_attempts_and_freedom_sessions() {
    let (core_one_reservation, core_one_addr) = dynamic_listener();
    let (core_two_reservation, core_two_addr) = dynamic_listener();
    let (target_one, target_one_addr) = dynamic_listener();
    let (target_two, target_two_addr) = dynamic_listener();
    drop(core_one_reservation);
    drop(core_two_reservation);
    let target_one_worker = spawn_target(target_one);
    let target_two_worker = spawn_target(target_two);

    let policy_one = Arc::new(RecordingPolicy::default());
    let policy_two = Arc::new(RecordingPolicy::default());
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp);
    let platform_one = PlatformNetwork::new(policy_one.clone(), coverage);
    let platform_two = PlatformNetwork::new(policy_two.clone(), coverage);
    let core_one = prepare(direct_config(&[core_one_addr], &["one"]), platform_one)
        .unwrap()
        .start()
        .unwrap();
    let core_two = prepare(direct_config(&[core_two_addr], &["two"]), platform_two)
        .unwrap()
        .start()
        .unwrap();

    freedom_exchange(core_one_addr, target_one_addr);
    freedom_exchange(core_two_addr, target_two_addr);
    target_one_worker.join().unwrap();
    target_two_worker.join().unwrap();
    let report_one = core_one.shutdown().unwrap();
    let report_two = core_two.shutdown().unwrap();

    assert_eq!(report_one.dispatcher().established(), 1);
    assert_eq!(report_two.dispatcher().established(), 1);
    assert_eq!(report_one.platform().policy_calls(), 1);
    assert_eq!(report_two.platform().policy_calls(), 1);
    assert_eq!(report_one.platform().connects_completed(), 1);
    assert_eq!(report_two.platform().connects_completed(), 1);
    let descriptors_one = policy_one.descriptors();
    let descriptors_two = policy_two.descriptors();
    assert_eq!(descriptors_one.len(), 1);
    assert_eq!(descriptors_two.len(), 1);
    assert_eq!(descriptors_one[0].attempt_id(), 1);
    assert_eq!(descriptors_two[0].attempt_id(), 1);
    assert_eq!(
        descriptors_one[0].purpose(),
        PlatformNetworkPurpose::FreedomTcp
    );
    assert_eq!(
        descriptors_two[0].purpose(),
        PlatformNetworkPurpose::FreedomTcp
    );
    assert!(!Arc::ptr_eq(&report_one, &report_two));
    drop(TcpListener::bind(core_one_addr).unwrap());
    drop(TcpListener::bind(core_two_addr).unwrap());
}

#[test]
fn windows_tun_teardown_allowance_extends_default_bound_and_preserves_higher_custom_bound() {
    let json = r#"{
        "general": { "schema": { "major": 1, "minor": 0 }, "lifecycle": { "shutdownDrainSecs": 5 } },
        "inbound": [{ "tag": "tun-in", "protocol": "tun", "settings": { "address": ["172.19.0.1/30"] } }],
        "dns": {
            "resolvers": [{ "tag": "h", "type": "hosts", "settings": { "entries": { "b1.test": ["127.0.0.1"] } } }],
            "final": "h"
        },
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    }"#;
    let config = weneed_config_adapter::load_core_config_json(json).unwrap();
    let default_policy = CoreHostPolicy::new(
        16,
        listener_policy(),
        TEST_POLL,
        TEST_POLL,
        Duration::from_secs(15),
    )
    .unwrap()
    .with_config_limits(&config)
    .with_windows_tun_teardown_allowance();
    assert_eq!(default_policy.shutdown_drain(), Some(Duration::from_secs(5)));
    assert_eq!(default_policy.shutdown_timeout(), Duration::from_secs(35));

    let custom_policy = CoreHostPolicy::new(
        16,
        listener_policy(),
        TEST_POLL,
        TEST_POLL,
        Duration::from_secs(60),
    )
    .unwrap()
    .with_config_limits(&config)
    .with_windows_tun_teardown_allowance();
    assert_eq!(custom_policy.shutdown_timeout(), Duration::from_secs(60));

    let with_startup = r#"{
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "lifecycle": { "startupTimeoutSecs": 7, "shutdownDrainSecs": 5 }
        },
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 1080 },
            "settings": { "versions": ["5"], "udpRelay": false }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    }"#;
    let with_startup_cfg = weneed_config_adapter::load_core_config_json(with_startup).unwrap();
    let policy_st = custom_policy.with_config_limits(&with_startup_cfg);
    assert_eq!(policy_st.startup_timeout(), Some(Duration::from_secs(7)));
}

#[test]
fn startup_timeout_secs_aborts_slow_startup() {
    struct SlowStartupSource;
    impl crate::NetworkSource for SlowStartupSource {
        fn snapshot(&self) -> Result<NetworkSourceSnapshot, crate::NetworkSourceError> {
            Ok(NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 1,
                default_ipv4: Some(PathId(1)),
                paths: vec![NetworkPath::new(PathId(1), None)],
                resolver_view: 1,
            })
        }

        fn stop(&self) {}
    }
    impl crate::NetworkChangeSource for SlowStartupSource {
        fn register(
            &self,
            _notifier: crate::NetworkChangeNotifier,
        ) -> Result<(), crate::NetworkSourceError> {
            thread::sleep(Duration::from_millis(1200));
            Ok(())
        }

        fn reconcile(
            &self,
            _require_complete: bool,
        ) -> Result<NetworkSourceSnapshot, crate::NetworkSourceError> {
            self.snapshot()
        }

        fn pending_registrations(&self) -> usize {
            0
        }
    }

    let port = crate::test_ports::free_v4_tcp_port();
    let config = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"startupTimeoutSecs":1,"shutdownDrainSecs":0}}}},
            "inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{port}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .unwrap();
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(3), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(6), session).unwrap();
    let policy = CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(10)).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let prepared = CoreInstanceBuilder::new(
        config,
        NeverResolver,
        FirstAddress,
        platform,
        policy,
    )
    .with_network_notifications(Arc::new(SlowStartupSource))
    .prepare()
    .unwrap();
    let err = prepared.start().unwrap_err();
    assert_eq!(
        err.failure(),
        CoreStartFailure::StartupTimeout {
            timeout: Duration::from_secs(1),
        }
    );
    assert_eq!(
        err.report().start_failure(),
        Some(CoreStartFailure::StartupTimeout {
            timeout: Duration::from_secs(1),
        })
    );
}

#[cfg(feature = "udp-relay")]
#[test]
fn direct_udp_association_remains_live_after_admission_stops() {
    use std::net::UdpSocket;

    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind local datagram target");
    let echo_port = echo.local_addr().expect("datagram target address").port();
    let inbound = SocketAddr::from((Ipv4Addr::LOCALHOST, crate::test_ports::free_v4_udp_port()));
    let cfg = weneed_config_adapter::load_core_config_json(&serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0},
                    "lifecycle": {"startupTimeoutSecs": 15, "shutdownDrainSecs": 8}},
        "inbound": [{"tag":"in","protocol":"direct",
            "listen":{"address":inbound.ip(),"port":inbound.port(),"networks":["udp"]},
            "settings":{"overrideAddress":"127.0.0.1","overridePort":echo_port,"udpTimeoutSecs":20}}],
        "outbound": [{"tag":"out","protocol":"direct"}],
        "route": {"final":"out"}
    }).to_string()).expect("compile Direct UDP configuration");
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll).expect("handshake policy");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(6), poll).expect("session policy");
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(6), session)
        .expect("listener policy");
    let policy = CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(15))
        .expect("Core shutdown policy").with_config_limits(&cfg);
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy), PlatformNetworkCoverage::all(),
    );
    let instance = crate::ConfiguredCoreInstanceBuilder::new(cfg, FirstAddress, platform, policy)
        .prepare().expect("prepare Core").start().expect("start Direct UDP");
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind local client");
    for socket in [&client, &echo] {
        socket.set_read_timeout(Some(Duration::from_secs(15))).expect("bound datagram receive");
    }
    let roundtrip = |payload: &[u8], phase| {
        client.send_to(payload, inbound).expect("send on Direct UDP association");
        let mut buffer = [0; 128];
        let (len, source) = echo.recv_from(&mut buffer).expect(phase);
        assert_eq!(&buffer[..len], payload);
        echo.send_to(&buffer[..len], source).expect("echo via the same association");
        let (len, source) = client.recv_from(&mut buffer).expect("association delivers the reply");
        assert_eq!(source, inbound);
        assert_eq!(&buffer[..len], payload);
    };
    roundtrip(b"association established", "target receives before shutdown");

    let control = instance.control();
    assert!(
        control.native_raw_socks_snapshot().is_some_and(|snapshot| snapshot.registry_entries == 0),
        "datagram drain accounting must not expose synthetic raw sessions",
    );
    control.request_shutdown();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !control.listeners_released() {
        assert!(Instant::now() < deadline, "admission never stopped: {:?}", control.status());
        thread::park_timeout(Duration::from_millis(5));
    }
    roundtrip(
        b"association still active after admission stopping",
        "target receives during the real shutdown grace period",
    );
    let report = instance.shutdown().expect("join Core supervisor");
    assert!(report.is_clean(), "{report:?}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end shutdownDrainSecs grace window and immediate zero-drain teardown test"
)]
fn shutdown_drain_secs_rejects_new_connections_and_drains_inflight_sessions() {
    use std::io::{self, Read as _, Write as _};
    use std::net::TcpStream;
    use std::sync::atomic::Ordering;
    use crate::CoreInstance;

    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let echo_stop_bg = Arc::clone(&echo_stop);
    let echo_thread = thread::spawn(move || {
        echo_listener.set_nonblocking(true).unwrap();
        let mut workers = Vec::new();
        while !echo_stop_bg.load(Ordering::Acquire) {
            match echo_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    workers.push(thread::spawn(move || {
                        let mut buf = [0u8; 256];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 || s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let start_native_core = |drain_secs: u64| -> (CoreInstance, SocketAddr, SocketAddr) {
        let api_port = crate::test_ports::free_v4_tcp_port();
        let socks_port = crate::test_ports::free_v4_tcp_port();
        let cfg_json = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "lifecycle": {"startupTimeoutSecs": 10, "shutdownDrainSecs": drain_secs},
                "api": {
                    "enabled": true,
                    "secret": "drain-test-secret-0123456789abcdef",
                    "listen": [{"address": "127.0.0.1", "port": api_port, "protocols": ["weneedHttp"]}]
                }
            },
            "dns": {
                "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {}}}],
                "final": "h"
            },
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let config = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
        let poll = Duration::from_millis(5);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll).unwrap();
        let listener =
            SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(5), session).unwrap();
        let policy = CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(10))
            .unwrap()
            .with_config_limits(&config);
        let platform = PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        let instance = crate::ConfiguredCoreInstanceBuilder::new(
            config,
            FirstAddress,
            platform,
            policy,
        )
        .prepare()
        .unwrap()
        .start()
        .unwrap();
        let socks_addr = instance.listener_addrs()[0];
        let api_addr = instance.api_listener_addrs()[0];
        (instance, socks_addr, api_addr)
    };

    let open_socks5 = |socks_addr: SocketAddr| -> TcpStream {
        let mut s = TcpStream::connect(socks_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        s
    };

    // 1. With shutdownDrainSecs = 2: new connections are rejected immediately while the active
    //    session finishes transferring data cleanly during the drain window, and shutdown returns
    //    promptly once the active session closes.
    let (core, socks_addr, api_addr) = start_native_core(2);
    let mut active = open_socks5(socks_addr);
    active.write_all(b"before-stop").unwrap();
    let mut buf = [0u8; 11];
    active.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"before-stop");

    let shutdown_started = Instant::now();
    let shutdown_thread = thread::spawn(move || core.shutdown().unwrap());

    // Wait until new connections to BOTH SOCKS and API listeners are rejected.
    let stop_accept_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < stop_accept_deadline {
        let socks_refused = TcpStream::connect_timeout(&socks_addr, Duration::from_millis(50)).is_err();
        let api_refused = TcpStream::connect_timeout(&api_addr, Duration::from_millis(50)).is_err();
        if socks_refused && api_refused {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        TcpStream::connect_timeout(&socks_addr, Duration::from_millis(50)).is_err(),
        "SOCKS listener must stop accepting new connections during shutdownDrainSecs"
    );
    assert!(
        TcpStream::connect_timeout(&api_addr, Duration::from_millis(50)).is_err(),
        "API listener must stop accepting new connections during shutdownDrainSecs"
    );

    // Existing active session must still work cleanly during the grace period!
    thread::sleep(Duration::from_millis(120));
    active.write_all(b"during-drain").unwrap();
    let mut buf2 = [0u8; 12];
    active.read_exact(&mut buf2).unwrap();
    assert_eq!(&buf2, b"during-drain");
    drop(active);

    let report = shutdown_thread.join().unwrap();
    assert_eq!(report.terminal_state(), CoreLifecycleState::Stopped);
    assert!(
        shutdown_started.elapsed() < Duration::from_millis(1500),
        "shutdown should finish promptly once active session drains (elapsed={:?})",
        shutdown_started.elapsed()
    );

    // 2. With shutdownDrainSecs = 0: active session is cancelled immediately without waiting.
    let (core0, zero_drain_socks_addr, _) = start_native_core(0);
    let mut active0 = open_socks5(zero_drain_socks_addr);
    active0.write_all(b"zero").unwrap();
    let mut b0 = [0u8; 4];
    active0.read_exact(&mut b0).unwrap();
    assert_eq!(&b0, b"zero");

    let zero_started = Instant::now();
    let report0 = core0.shutdown().unwrap();
    assert_eq!(report0.terminal_state(), CoreLifecycleState::Stopped);
    assert!(
        zero_started.elapsed() < Duration::from_millis(1000),
        "shutdownDrainSecs=0 must cancel active sessions without waiting (elapsed={:?})",
        zero_started.elapsed()
    );
    let mut trailing = [0u8; 4];
    let after_zero = active0.read(&mut trailing);
    assert!(
        matches!(after_zero, Ok(0) | Err(_)),
        "active session must be torn down immediately on shutdownDrainSecs=0: {after_zero:?}"
    );

    echo_stop.store(true, Ordering::Release);
    let _ = echo_thread.join();
}
