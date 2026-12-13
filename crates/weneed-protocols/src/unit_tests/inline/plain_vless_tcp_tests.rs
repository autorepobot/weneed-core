// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DialError, FirstAddress};

use super::*;
use super::super::*;

struct ObservedTargetWriter {
    inner: RelayTargetIo,
    waits: Arc<AtomicUsize>,
}

impl Write for ObservedTargetWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = self.inner.write(bytes);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            self.waits.fetch_add(1, Ordering::AcqRel);
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct TargetTestCancellation(CancellationToken);
impl Drop for TargetTestCancellation {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn target_pressure_test_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    listener.set_recv_buffer_size(256 * 1024)?;
    listener.bind(&std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)).into())?;
    listener.listen(1)?;
    let target = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    target.set_send_buffer_size(1024)?;
    target.set_tcp_nodelay(true)?;
    target.connect(&listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    let target: TcpStream = target.into();
    let peer: TcpStream = peer.into();
    peer.set_read_timeout(Some(Duration::from_secs(5)))?;
    peer.set_write_timeout(Some(Duration::from_secs(5)))?;
    target.set_nonblocking(true)?;
    eprintln!(
        "COUNTED_TARGET_PRESSURE setup send_buffer_bytes={} peer_receive_buffer_bytes={} nodelay={}",
        socket2::SockRef::from(&target).send_buffer_size()?,
        socket2::SockRef::from(&peer).recv_buffer_size()?,
        target.nodelay()?
    );
    Ok((target, peer))
}

fn target_test_bytes() -> Vec<u8> {
    let mut state = 0x3927_0928_0000_0001_u64;
    (0..2 * 1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn counted_target_pressure_preserves_bytes_and_delayed_reverse_halfclose() {
    let (target, mut peer) = target_pressure_test_pair().unwrap();
    let poll = Duration::from_millis(5);
    let mut reader =
        RelayTargetIo::new(target.try_clone().unwrap(), poll, Interest::READABLE).unwrap();
    let waits = Arc::new(AtomicUsize::new(0));
    let mut writer = ObservedTargetWriter {
        inner: RelayTargetIo::new(target, poll, Interest::WRITABLE).unwrap(),
        waits: Arc::clone(&waits),
    };
    let cancellation = CancellationToken::new();
    let stop = AtomicBool::new(false);
    let payload = target_test_bytes();
    let started = Instant::now();
    std::thread::scope(|scope| {
        let _cancel_on_failure = TargetTestCancellation(cancellation.clone());
        let write = scope.spawn(|| -> io::Result<()> {
            for chunk in payload.chunks(16 * 1024) {
                write_target_retry(&mut writer, chunk, &stop, &cancellation)?;
            }
            writer.inner.shutdown(Shutdown::Write)
        });
        let target = scope.spawn(|| -> io::Result<()> {
            // Hold peer reads until the original writer actually waits.
            // Socket buffers and TCP_NODELAY were set before the handshake.
            let pressure_deadline = Instant::now() + Duration::from_secs(2);
            while waits.load(Ordering::Acquire) == 0 {
                assert!(
                    Instant::now() < pressure_deadline,
                    "counted target never waited under pressure"
                );
                thread::sleep(poll);
            }
            eprintln!(
                "COUNTED_TARGET_PRESSURE phase=pressure_released elapsed_ms={} write_waits={}",
                started.elapsed().as_millis(),
                waits.load(Ordering::Acquire)
            );
            let mut received = Vec::new();
            peer.read_to_end(&mut received)?;
            eprintln!(
                "COUNTED_TARGET_PRESSURE phase=upload_eof elapsed_ms={} bytes={}",
                started.elapsed().as_millis(),
                received.len()
            );
            assert_eq!(received, payload);
            thread::sleep(Duration::from_millis(1200));
            peer.write_all(b"reverse-after-target-eof")?;
            eprintln!(
                "COUNTED_TARGET_PRESSURE phase=delayed_reply_sent elapsed_ms={}",
                started.elapsed().as_millis()
            );
            peer.shutdown(Shutdown::Write)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut response = Vec::new();
        loop {
            assert!(
                Instant::now() < deadline,
                "counted target reverse direction did not finish"
            );
            let mut bytes = [0; 64];
            match reader.read(&mut bytes) {
                Ok(0) => {
                    eprintln!(
                        "COUNTED_TARGET_PRESSURE phase=reverse_eof elapsed_ms={} bytes={}",
                        started.elapsed().as_millis(),
                        response.len()
                    );
                    break;
                }
                Ok(count) => response.extend_from_slice(&bytes[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("counted target read failed: {error}"),
            }
        }
        assert_eq!(response, b"reverse-after-target-eof");
        write.join().unwrap().unwrap();
        target.join().unwrap().unwrap();
    });
    assert!(
        waits.load(Ordering::Acquire) > 0,
        "the pressure control did not enter a target write wait"
    );
}

#[test]
fn counted_target_pending_write_cancels_without_a_second_owner() {
    let (target, _held_peer) = target_pressure_test_pair().unwrap();
    let waits = Arc::new(AtomicUsize::new(0));
    let mut writer = ObservedTargetWriter {
        inner: RelayTargetIo::new(target, Duration::from_millis(5), Interest::WRITABLE)
            .unwrap(),
        waits: Arc::clone(&waits),
    };
    let cancellation = CancellationToken::new();
    let payload = target_test_bytes();
    thread::scope(|scope| {
        let _cancel_on_failure = TargetTestCancellation(cancellation.clone());
        let worker = scope.spawn(|| -> io::Result<()> {
            let stop = AtomicBool::new(false);
            // Keep feeding chunks until cancellation (capped at 64 MiB) so OSes
            // with large loopback buffers (such as Windows Server) reliably hit WouldBlock.
            for _ in 0..32 {
                for chunk in payload.chunks(16 * 1024) {
                    write_target_retry(&mut writer, chunk, &stop, &cancellation)?;
                }
            }
            Ok(())
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while waits.load(Ordering::Acquire) == 0 {
            assert!(
                Instant::now() < deadline,
                "counted target never waited under pressure"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let cancelled_at = Instant::now();
        cancellation.cancel();
        let error = worker.join().unwrap().unwrap_err();
        assert!(cancelled_at.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            error
                .get_ref()
                .and_then(<dyn Error + Send + Sync>::downcast_ref::<RelayInterruption>),
            Some(RelayInterruption::Cancelled)
        ));
    });
}

#[test]
fn relay_first_failure_survives_sibling_stop_and_late_cancel() {
    let first = Mutex::new(None);
    let cancellation = CancellationToken::new();
    // The downlink records its actual error before signalling the sibling
    // to stop. The uplink may then finish its in-flight target write with
    // our synthetic interruption; join order cannot replace the error.
    assert!(matches!(
        record_direction_result(
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "downlink original failure"
            )),
            &first
        ),
        EncryptedDirectionEnd::Cancelled,
    ));
    cancellation.cancel();
    record_direction_result(
        Err(relay_interruption(RelayInterruption::SiblingStopped)),
        &first,
    );
    record_direction_result(
        Err(relay_interruption(RelayInterruption::Cancelled)),
        &first,
    );
    let error = first.into_inner().unwrap().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "downlink original failure");

    // A genuine provider Interrupted error is not our cancellation marker.
    let first = Mutex::new(None);
    record_direction_result(
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "provider interruption",
        )),
        &first,
    );
    let error = first.into_inner().unwrap().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(error.to_string(), "provider interruption");
}

#[test]
fn cancelled_encrypted_target_write_retry_does_not_need_downlink_stop() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let error = write_target_retry(
        &mut socket,
        b"never-write",
        &AtomicBool::new(false),
        &cancellation,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
}
/// A waiting download takes its turn before the 10 ms upload poller can reacquire the gate.
/// Regression test for RUST-ENCRYPTED-VISION-RELAY-STARVATION-20260926.
#[test]
fn fair_turn_gate_serves_waiters_in_ticket_order() {
    let turn = FairTurn::new();
    let log = Arc::new(Mutex::new(Vec::new()));
    let hold = turn.wait_turn();
    thread::scope(|scope| {
        let log_a = Arc::clone(&log);
        let turn_a = &turn;
        let a = scope.spawn(move || {
            let _turn = turn_a.wait_turn();
            log_a.lock().unwrap().push("A");
        });
        thread::sleep(Duration::from_millis(50));
        let log_b = Arc::clone(&log);
        let turn_b = &turn;
        let b = scope.spawn(move || {
            let _turn = turn_b.wait_turn();
            log_b.lock().unwrap().push("B");
        });
        thread::sleep(Duration::from_millis(50));
        drop(hold);
        a.join().unwrap();
        b.join().unwrap();
    });
    assert_eq!(log.lock().unwrap().as_slice(), ["A", "B"]);
}
const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("resolver must not be called")
    }
}

struct FailingResolver(Arc<AtomicUsize>);

impl Resolver for FailingResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ResolveError::failed("injected routing DNS failure"))
    }
}

struct CancellingResolver(Arc<AtomicUsize>);

impl Resolver for CancellingResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ResolveError::Cancelled)
    }
}

struct NeverDialer(AtomicUsize);

impl Dialer for NeverDialer {
    type Connection = TcpStream;

    fn dial(&self, _target: &Destination) -> Result<Self::Connection, DialError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Err(DialError::new("not connected in a construction test"))
    }
}

fn plan(outbounds: &str, route: &str) -> weneed_config_adapter::CoreConfigPlan {
    parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in",
                "protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{"users":[{{"uuid":"{ID}"}}]}}
            }}],
            "outbound":{outbounds},
            "route":{route}
        }}"#
    ))
    .unwrap()
}

fn service(
    plan: &weneed_config_adapter::CoreConfigPlan,
) -> Result<
    PlainVlessTcpService<NeverResolver, NeverDialer, FirstAddress>,
    PlainVlessTcpServiceBuildError,
> {
    PlainVlessTcpService::from_plans(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        NeverResolver,
        NeverDialer(AtomicUsize::new(0)),
        FirstAddress,
    )
}

fn target() -> Destination {
    Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        443,
    )
}

#[test]
fn no_route_uses_the_first_configured_outbound_only() {
    let plan = plan(
        r#"[
            {"protocol":"direct","tag":"first"},
            {"protocol":"direct","tag":"second"}
        ]"#,
        r#"{"final":"first"}"#,
    );
    let service = PlainVlessTcpService::from_plans(
        &plan.inbounds()[0],
        plan.outbounds(),
        None,
        NeverResolver,
        NeverDialer(AtomicUsize::new(0)),
        FirstAddress,
    )
    .unwrap();
    assert_eq!(
        service.selected_outbound(&target()).unwrap().tag.as_ref(),
        "first"
    );
}

#[test]
fn unknown_route_tag_never_falls_back_to_the_first_outbound() {
    let plan = plan(
        r#"[
            {"protocol":"direct","tag":"first"},
            {"protocol":"direct","tag":"missing"}
        ]"#,
        r#"{
            "rules":[{
                "when":{"domain":["origin.example"]},
                "action":{"type":"route","outbound":"missing"}
            }],
            "final":"first"
        }"#,
    );
    let service = PlainVlessTcpService::from_plans(
        &plan.inbounds()[0],
        &plan.outbounds()[..1],
        plan.routing(),
        NeverResolver,
        NeverDialer(AtomicUsize::new(0)),
        FirstAddress,
    )
    .unwrap();
    assert!(matches!(
        service.selected_outbound(&target()),
        Err(PlainVlessTcpServiceError::UnknownOutboundTag(tag)) if tag.as_ref() == "missing"
    ));
}

#[test]
fn required_route_dns_failure_never_falls_back_to_the_first_outbound() {
    let plan = plan(
        r#"[
            {"protocol":"direct","tag":"first"},
            {"protocol":"direct","tag":"direct"},
            {"protocol":"direct","tag":"fallback"}
        ]"#,
        r#"{
            "rules":[
                {"action":{"type":"resolve"}},
                {"when":{"dstIp":["203.0.113.0/24"]},"action":{"type":"route","outbound":"direct"}}
            ],
            "final":"fallback"
        }"#,
    );
    let cancel_lookups = Arc::new(AtomicUsize::new(0));
    let cancel_service = PlainVlessTcpService::from_plans(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        CancellingResolver(Arc::clone(&cancel_lookups)),
        NeverDialer(AtomicUsize::new(0)),
        FirstAddress,
    )
    .unwrap();
    assert!(matches!(
        cancel_service.selected_outbound(&target()),
        Err(PlainVlessTcpServiceError::Route(
            RouteError::ResolutionFailed(ResolveError::Cancelled)
        ))
    ));
    assert_eq!(cancel_lookups.load(Ordering::SeqCst), 1);

    let fail_lookups = Arc::new(AtomicUsize::new(0));
    let fail_service = PlainVlessTcpService::from_plans(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        FailingResolver(Arc::clone(&fail_lookups)),
        NeverDialer(AtomicUsize::new(0)),
        FirstAddress,
    )
    .unwrap();
    assert_eq!(
        fail_service.selected_outbound(&target()).unwrap().tag.as_ref(),
        "fallback"
    );
    assert_eq!(fail_lookups.load(Ordering::SeqCst), 1);
}

#[test]
fn duplicate_nonempty_tags_fail_at_construction() {
    let error = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in",
                "protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{"users":[{{"uuid":"{ID}"}}]}}
            }}],
            "outbound":[
                {{"protocol":"direct","tag":"same"}},
                {{"protocol":"direct","tag":"same"}}
            ],
            "route":{{"final":"same"}}
        }}"#
    ))
    .unwrap_err();
    assert!(
        error.to_string().contains("duplicate"),
        "expected duplicate outbound tag error, got: {error}"
    );
}

#[test]
fn effective_unimplemented_outbound_fields_fail_closed() {
    let cases = [
        (
            format!(
                r#"[{{"tag":"out","protocol":"vless","server":{{"address":"edge.example","port":443}},"settings":{{"uuid":"{ID}"}}}}]"#
            ),
            "streamSettings",
        ),
        (
            r#"[{"tag":"out","protocol":"socks","server":{"address":"127.0.0.1","port":1080}}]"#
                .to_owned(),
            "socks",
        ),
        (
            r#"[{"tag":"out","protocol":"http","server":{"address":"127.0.0.1","port":8080}}]"#
                .to_owned(),
            "http",
        ),
        (
            r#"[{"tag":"out","protocol":"direct","settings":{"egressFilter":{"denyPrivateIp":true}}}]"#
                .to_owned(),
            "direct egress requires the owned server network",
        ),
    ];
    for (outbound, feature) in cases {
        let plan = plan(&outbound, r#"{"final":"out"}"#);
        assert!(matches!(
            service(&plan),
            Err(PlainVlessTcpServiceBuildError::UnsupportedOutboundFeature {
                outbound_index: 0,
                feature: actual
            }) if actual == feature
        ));
    }
}

#[test]
fn every_validated_freedom_strategy_maps_without_loss() {
    let cases = [
        (DomainStrategyPlan::AsIs, FreedomStrategy::AsIs),
        (DomainStrategyPlan::UseIp, FreedomStrategy::UseIp),
        (DomainStrategyPlan::UseIpv4, FreedomStrategy::UseIpv4),
        (DomainStrategyPlan::UseIpv6, FreedomStrategy::UseIpv6),
        (
            DomainStrategyPlan::UseIpv4ThenIpv6,
            FreedomStrategy::UseIpv4ThenIpv6,
        ),
        (
            DomainStrategyPlan::UseIpv6ThenIpv4,
            FreedomStrategy::UseIpv6ThenIpv4,
        ),
        (DomainStrategyPlan::ForceIp, FreedomStrategy::ForceIp),
        (DomainStrategyPlan::ForceIpv4, FreedomStrategy::ForceIpv4),
        (DomainStrategyPlan::ForceIpv6, FreedomStrategy::ForceIpv6),
        (
            DomainStrategyPlan::ForceIpv4ThenIpv6,
            FreedomStrategy::ForceIpv4ThenIpv6,
        ),
        (
            DomainStrategyPlan::ForceIpv6ThenIpv4,
            FreedomStrategy::ForceIpv6ThenIpv4,
        ),
    ];
    for (plan, expected) in cases {
        assert_eq!(map_freedom_strategy(plan), expected);
    }
}
